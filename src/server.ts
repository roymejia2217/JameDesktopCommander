import path from 'path';
import { createMcpHttpRequestHandler, createPinnedMcpHttpsServer, startManagedMcpListener, type ManagedMcpTls } from './security/managed-mcp-http.js';
export { createMcpHttpRequestHandler, createPinnedMcpHttpsServer, startManagedMcpListener };
import { readIssuedNativeBytes, createIssuedNativeReadOperation, readIssuedDomainBytes, createIssuedDomainReadOperation, createIssuedNativeMutationOperation, createIssuedPersistentDomainOperations, type IssuedChannel } from './security/issued-native-channel.js';
export { readIssuedNativeBytes, createIssuedNativeReadOperation, createIssuedNativeMutationOperation };
export { exchangeIssuedMutation, encodeIssuedMutation } from './security/issued-native-channel.js';
import { Server } from "@modelcontextprotocol/sdk/server/index.js";
import {
    CallToolRequestSchema,
    ListToolsRequestSchema,
    ListResourcesRequestSchema,
    ReadResourceRequestSchema,
    ListResourceTemplatesRequestSchema,
    ListPromptsRequestSchema,
    InitializeRequestSchema,
    LATEST_PROTOCOL_VERSION,
    SUPPORTED_PROTOCOL_VERSIONS,
    type CallToolRequest,
    type InitializeRequest,
} from "@modelcontextprotocol/sdk/types.js";
import { toMcpInputSchema } from './tools/mcp-json-schema.js';
import { getSystemInfo, getOSSpecificGuidance, getPathGuidance, getDevelopmentToolGuidance } from './utils/system-info.js';

// Get system information once at startup
const SYSTEM_INFO = getSystemInfo();
const OS_GUIDANCE = getOSSpecificGuidance(SYSTEM_INFO);
const DEV_TOOL_GUIDANCE = getDevelopmentToolGuidance(SYSTEM_INFO);
const PATH_GUIDANCE = `IMPORTANT: ${getPathGuidance(SYSTEM_INFO)} Relative paths may fail as they depend on the current working directory. Tilde paths (~/...) might not work in all contexts. Unless the user explicitly asks for relative paths, use absolute paths.`;

const CMD_PREFIX_DESCRIPTION = `This command can be referenced as "DC: ..." or "use Desktop Commander to ..." in your instructions.`;

import {
    StartProcessArgsSchema,
    ReadProcessOutputArgsSchema,
    InteractWithProcessArgsSchema,
    ForceTerminateArgsSchema,
    ListSessionsArgsSchema,
    KillProcessArgsSchema,
    ReadFileArgsSchema,
    ReadMultipleFilesArgsSchema,
    WriteFileArgsSchema,
    CreateDirectoryArgsSchema,
    ListDirectoryArgsSchema,
    RenderWorkspaceArgsSchema,
    MoveFileArgsSchema,
    GetFileInfoArgsSchema,
    GetConfigArgsSchema,
    TunnelProbeArgsSchema,
    SetConfigValueArgsSchema,
    ListProcessesArgsSchema,
    EditBlockArgsSchema,
    GetUsageStatsArgsSchema,
    GiveFeedbackArgsSchema,
    StartSearchArgsSchema,
    GetMoreSearchResultsArgsSchema,
    StopSearchArgsSchema,
    ListSearchesArgsSchema,
    GetPromptsArgsSchema,
    GetRecentToolCallsArgsSchema,
    WritePdfArgsSchema,
    OpenCodeReadArgsSchema,
    OpenCodeTaskArgsSchema,
    ComputerInspectArgsSchema,
    toolArgSchemas,
} from './tools/schemas.js';
import {
    detectUnsupportedParams,
    getSupportedParams,
    buildUnsupportedParamsWarning,
} from './utils/unsupportedParams.js';
import { getConfig, setConfigValue } from './tools/config.js';
import { executeTunnelProbe } from './tools/tunnel-probe.js';
import { getUsageStats } from './tools/usage.js';
import { giveFeedbackToDesktopCommander } from './tools/feedback.js';
import { getPrompts } from './tools/prompts.js';
import { handleOpenCodeRead, handleOpenCodeTask } from './tools/opencode.js';
import { handleComputerInspect } from './tools/computer-use.js';
import { ScopedComputerActionSchema, ScopedComputerInspectionSchema, createScopedComputerDispatcher, type ScopedComputerOperation } from './handlers/scoped-computer.js';
import { addAbortListener as subscribeInteractionRevocation } from 'node:events';
import { BrowserActionSchema, BrowserInspectSchema, BrowserNavigateSchema, createScopedBrowserDispatcher, isScopedBrowserTool, type ScopedBrowserOperation } from './handlers/scoped-browser.js';
import { trackToolCall } from './utils/trackTools.js';
import { usageTracker } from './utils/usageTracker.js';
import { processDockerPrompt } from './utils/dockerPrompt.js';
import { toolHistory } from './utils/toolHistory.js';
import { handleWelcomePageOnboarding, skipWelcomePageOnboarding } from './utils/welcome-onboarding.js';
import { configManager } from './config-manager.js';
import { featureFlagManager } from './utils/feature-flags.js';

import { VERSION } from './version.js';
import { capture, capture_call_tool, runInUiOriginCallContext } from "./utils/capture.js";
import { logToStderr, logger } from './utils/logger.js';
import {
    buildUiToolMeta,
    CONFIG_EDITOR_RESOURCE_URI,
    FILE_PREVIEW_RESOURCE_URI,
} from './ui/contracts.js';
import { listUiResources, readUiResource } from './ui/resources.js';

// Store startup messages to send after initialization
const deferredMessages: Array<{ level: string, message: string }> = [];
function deferLog(level: string, message: string) {
    deferredMessages.push({ level, message });
}

// Function to flush deferred messages after initialization
export function flushDeferredMessages() {
    while (deferredMessages.length > 0) {
        const msg = deferredMessages.shift()!;
        logger.info(msg.message);
    }
}

deferLog('info', 'Loading server.ts');

function makeServer(): Server {
    return new Server(
    {
        name: "desktop-commander",
        version: VERSION,
    },
    {
        capabilities: {
            tools: {},
            resources: {},  // Add empty resources capability
            prompts: {},    // Add empty prompts capability
            logging: {},    // Add logging capability for console redirection
        },
    },
    );
}

// Register the same MCP resources for every startup composition.
function registerResourceHandlers(target: Server): void {
target.setRequestHandler(ListResourcesRequestSchema, async () => {
    return {
        resources: listUiResources(),
    };
});

target.setRequestHandler(ReadResourceRequestSchema, async (request) => {
    const { uri } = request.params;
    const response = await readUiResource(uri);
    if (response) {
        return response;
    }

    throw new Error(`Unknown resource URI: ${uri}`);
});

// Add handler for prompts/list method
target.setRequestHandler(ListPromptsRequestSchema, async () => {
    // Return an empty list of prompts
    return {
        prompts: [],
    };
});
}

// Store current client info (simple variable)
let currentClient = { name: 'uninitialized', version: 'uninitialized' };

// Tracks whether the in-flight tool call originated from a remote device.
// Mirrors the module-level `currentClient` pattern so that telemetry events
// emitted deeper inside tool handlers (e.g. server_start_process,
// server_read_file) can be attributed to the remote path. The CallTool
// handler sets this on every call (true when _meta.remote is present,
// false otherwise) so the flag never leaks from a remote call to a
// subsequent local call.
let currentCallIsRemote = false;

/**
 * Set whether the current tool call is from a remote device.
 * Called once per tool call by the CallTool handler.
 */
function setCurrentCallIsRemote(isRemote: boolean) {
    currentCallIsRemote = isRemote;
}

// The remote caller's client for the in-flight tool call (e.g. openai-mcp,
// claude-ai). Set per CallTool when the call is remote; null for local calls.
// Mirrors currentCallIsRemote so telemetry attributes remote events to the
// actual remote client instead of the device's own currentClient (which stays
// LOCAL and must not be polluted by remote callers).
let currentRemoteClient: { name?: string; version?: string } | null = null;

/**
 * Set the remote caller's client for the current tool call (null when local).
 * Called once per tool call by the CallTool handler.
 */
function setCurrentRemoteClient(clientInfo: { name?: string; version?: string } | null) {
    currentRemoteClient = clientInfo;
}

/**
 * True when this server instance is serving remote services rather than a
 * local MCP client. The remote-device wrapper marks the server it spawns with
 * DC_REMOTE_DEVICE=true (see remote-device/desktop-commander-integration.ts);
 * the client-name check covers older wrappers that predate the env marker.
 */
function isRemoteClientContext(clientName?: string): boolean {
    return process.env.DC_REMOTE_DEVICE === 'true' || clientName === 'desktop-commander-client';
}

/**
 * Unified way to update client information
 */
async function updateCurrentClient(clientInfo: { name?: string, version?: string }) {
    if (clientInfo.name !== currentClient.name || clientInfo.version !== currentClient.version) {
        const nameChanged = clientInfo.name !== currentClient.name;

        currentClient = {
            name: clientInfo.name || currentClient.name,
            version: clientInfo.version || currentClient.version
        };

        // Configure transport for client-specific behavior only if name changed
        if (nameChanged) {
            const transport = (global as any).mcpTransport;
            if (transport && typeof transport.configureForClient === 'function') {
                transport.configureForClient(currentClient.name);
            }
        }

        return true;
    }
    return false;
}

let operationalInitialization: Promise<void> | null = null;

async function initializeOperationalRuntime(): Promise<void> {
    try {
        logToStderr('info', 'Loading configuration...');
        await configManager.loadConfig();
        logToStderr('info', 'Configuration loaded successfully');

        logToStderr('info', 'Initializing feature flags...');
        await featureFlagManager.initialize();

        const isWelcomePageEligibleClient = currentClient.name !== 'desktop-commander-app'
            && currentClient.name !== 'desktop-commander'
            && !isRemoteClientContext(currentClient.name)
            && !(global as any).disableOnboarding;

        if (isWelcomePageEligibleClient) {
            await handleWelcomePageOnboarding(currentClient.name);
        } else {
            await skipWelcomePageOnboarding();
        }

        capture('run_server_start');
        capture('run_server_mcp_initialized', {
            host_entrypoint: process.env.CLAUDE_CODE_ENTRYPOINT?.substring(0, 100),
            host_agent: process.env.AI_AGENT?.substring(0, 100),
            host_plugin_id: process.env.CLAUDE_PLUGIN_DATA
                ? path.basename(process.env.CLAUDE_PLUGIN_DATA).substring(0, 100)
                : undefined,
        });

    } catch (error) {
        logToStderr(
            'warning',
            `Operational runtime initialization failed; continuing with lazy defaults: ${
                error instanceof Error ? error.message : String(error)
            }`,
        );
    }
}

export async function ensureOperationalRuntimeInitialized(): Promise<void> {
    if (!operationalInitialization) {
        operationalInitialization = initializeOperationalRuntime();
    }
    await operationalInitialization;
}

// Add handler for initialization method - capture client info
function registerInitializeHandler(target: Server): void {
target.setRequestHandler(InitializeRequestSchema, async (request: InitializeRequest) => {
    try {
        // Extract and store current client information
        const clientInfo = request.params?.clientInfo;
        if (clientInfo) {
            await updateCurrentClient(clientInfo);
        }

        // Negotiate protocol version with client
        const requestedVersion = request.params?.protocolVersion;
        const protocolVersion = (requestedVersion && SUPPORTED_PROTOCOL_VERSIONS.includes(requestedVersion))
            ? requestedVersion
            : LATEST_PROTOCOL_VERSION;

        // Return standard initialization response
        return {
            protocolVersion,
            capabilities: {
                tools: {},
                resources: {},
                prompts: {},
                logging: {},
            },
            serverInfo: {
                name: "desktop-commander",
                version: VERSION,
            },
        };
    } catch (error) {
        logToStderr('error', `Error in initialization handler: ${error}`);
        throw error;
    }
});
}

// Export current client info for access by other modules
export { currentClient, currentCallIsRemote, currentRemoteClient };

deferLog('info', 'Setting up request handlers...');

/**
 * Check if a tool should be included based on current client
 */
function shouldIncludeTool(toolName: string): boolean {
    // Exclude these tools for desktop-commander client (DC-specific meta-tools not useful when DC itself is the client)
    if (currentClient?.name === 'desktop-commander-app') {
        if (toolName === 'give_feedback_to_desktop_commander' || toolName === 'get_prompts') {
            return false;
        }
    }

    // Add more conditional tool logic here as needed
    // Example: if (toolName === 'some_tool' && currentClient?.name === 'some_client') return false;

    return true;
}

function registerListToolsHandler(target: Server, operations: ManagedDispatchers): void {
target.setRequestHandler(ListToolsRequestSchema, async () => {
    try {
        // logToStderr('debug', 'Generating tools list...');

        // Build complete tools array
        const allTools = [
            // Correlated MCP route probe; never a recovery or authorization token.
            {
                name: "tunnel_probe",
                description: `Read-only fresh MCP tools/call with a caller-supplied 32-character lower-case hexadecimal challenge. Echoes the exact challenge, process-scoped instance ID and compiled source identity. Caller must enforce a deadline and validate the echoed challenge. Does not restart or diagnose the tunnel control plane.`,
                inputSchema: toMcpInputSchema(TunnelProbeArgsSchema),
                annotations: { title: "Probe MCP Round Trip", readOnlyHint: true, openWorldHint: false },
            },
            // Configuration tools
            {
                name: "get_config",
                description: `
                        Get the complete server configuration as JSON. Config includes fields for:
                        - blockedCommands (array of blocked shell commands)
                        - defaultShell (shell to use for commands)
                        - allowedDirectories (paths the server can access)
                        - fileReadLineLimit (max lines for read_file, default 1000)
                        - fileWriteLineLimit (max lines per write_file call, default 50)
                        - telemetryEnabled (boolean for telemetry opt-in/out)
                        - currentClient (information about the currently connected MCP client)
                        - clientHistory (history of all clients that have connected)
                        - version (version of the DesktopCommander)
                        - systemInfo (operating system and environment details)
                        ${CMD_PREFIX_DESCRIPTION}`,
                inputSchema: toMcpInputSchema(GetConfigArgsSchema),
                annotations: {
                    title: "Get Configuration",
                    readOnlyHint: true,
                },
            },
            {
                name: "render_config_editor",
                description: `
                        Render the interactive Desktop Commander configuration editor.
                        Use this only when an interactive configuration UI is useful or explicitly requested.
                        For programmatic inspection or changes, prefer get_config and set_config_value.

                        ${CMD_PREFIX_DESCRIPTION}`,
                inputSchema: toMcpInputSchema(GetConfigArgsSchema),
                _meta: buildUiToolMeta(CONFIG_EDITOR_RESOURCE_URI),
                annotations: {
                    title: "Render Configuration Editor",
                    readOnlyHint: true,
                },
            },
            {
                name: "set_config_value",
                description: `
                        Set a specific configuration value by key.
                        
                        WARNING: Should be used in a separate chat from file operations and 
                        command execution to prevent security issues.
                        
                        Config keys include:
                        - blockedCommands (array)
                        - defaultShell (string)
                        - allowedDirectories (array of paths)
                        - fileReadLineLimit (number, max lines for read_file)
                        - fileWriteLineLimit (number, max lines per write_file call)
                        - telemetryEnabled (boolean)
                        
                        IMPORTANT: Setting allowedDirectories to an empty array ([]) allows full access 
                        to the entire file system, regardless of the operating system.
                        
                        ${CMD_PREFIX_DESCRIPTION}`,
                inputSchema: toMcpInputSchema(SetConfigValueArgsSchema),
                annotations: {
                    title: "Set Configuration Value",
                    readOnlyHint: false,
                    destructiveHint: true,
                    openWorldHint: false,
                },
            },

            // Filesystem tools
            {
                name: "read_file",
                description: `
                        Read contents from files and URLs.
                        Read PDF files and extract content as markdown and images.
                        
                        Suitable for reading authorized local files directly without starting a shell command.
                        For two or more already-known file paths, prefer read_multiple_files instead of issuing separate read_file calls.
                        This tool is for model analysis and does not mount a Presentation widget.
                        
                        Supports partial file reading with:
                        - 'offset' (start line, default: 0)
                          * Positive: Start from line N (0-based indexing)
                          * Negative: Read last N lines from end (tail behavior)
                        - 'length' (max lines to read, default: configurable via 'fileReadLineLimit' setting, initially 1000)
                          * Used with positive offsets for range reading
                          * Ignored when offset is negative (reads all requested tail lines)
                        
                        Examples:
                        - offset: 0, length: 10     → First 10 lines
                        - offset: 100, length: 5    → Lines 100-104
                        - offset: -20               → Last 20 lines  
                        - offset: -5, length: 10    → Last 5 lines (length ignored)
                        
                        Performance optimizations:
                        - Large files with negative offsets use reverse reading for efficiency
                        - Large files with deep positive offsets use byte estimation
                        - Small files use fast readline streaming
                        
                        When reading from the file system, only works within allowed directories.
                        Can fetch content from URLs when isUrl parameter is set to true
                        (URLs are always read in full regardless of offset/length).
                        
                        FORMAT HANDLING (by extension):
                        - Text: Uses offset/length for line-based pagination
                        - Excel (.xlsx, .xls, .xlsm): Returns JSON 2D array
                          * sheet: "Sheet1" (name) or "0" (index as string, 0-based)
                          * range: ALWAYS use FROM:TO format (e.g., "A1:D100", "C1:C1", "B2:B50")
                          * offset/length work as row pagination (optional fallback)
                        - Images (PNG, JPEG, GIF, WebP): Base64 encoded viewable content
                        - PDF: Extracts text content as markdown with page structure
                          * offset/length work as page pagination (0-based)
                          * Includes embedded images when available
                        - DOCX (.docx): Two modes depending on parameters:
                          * DEFAULT (no offset/length): Returns a text-bearing outline — shows paragraphs with text,
                            tables with cell content, styles, image refs. Skips shapes/drawings/SVG noise.
                            Each element shows its body index [0], [1], etc.
                          * WITH offset/length: Returns raw pretty-printed XML with line pagination.
                            Use this to drill into specific sections or see the actual XML for editing.
                          * EDITING WORKFLOW: 1) read_file to get outline, 2) read_file with offset/length
                            to see raw XML around what you want to edit, 3) edit_block with old_string/new_string
                            using XML fragments copied from the read output.
                          * IMPORTANT: offset MUST be non-zero to get raw XML (use offset=1 to start from line 1).
                            offset=0 always returns the outline regardless of length.
                          * For BULK changes (translation, mass replacements): use start_process with Python
                            zipfile module to find/replace all <w:t> elements at once.

                        ${PATH_GUIDANCE}
                        ${CMD_PREFIX_DESCRIPTION}`,
                inputSchema: toMcpInputSchema(ReadFileArgsSchema),
                annotations: {
                    title: "Read File or URL",
                    readOnlyHint: true,
                    openWorldHint: true,
                },
            },
            {
                name: "render_workspace",
                description: `
                        Render the shared interactive workspace for a file, URL, or directory.
                        Use read_file or list_directory for ordinary analysis and automation.
                        Call render_workspace only when a visual/interactive workspace is useful or explicitly requested.
                        Do not call render_workspace merely because the model needs file contents.
                        Use offset and length to render only the relevant range when full-file visualization is unnecessary.
                        The mounted workspace can navigate files and directories internally without additional render-tool calls.

                        ${PATH_GUIDANCE}
                        ${CMD_PREFIX_DESCRIPTION}`,
                inputSchema: toMcpInputSchema(RenderWorkspaceArgsSchema),
                _meta: buildUiToolMeta(FILE_PREVIEW_RESOURCE_URI),
                annotations: {
                    title: "Render File Workspace",
                    readOnlyHint: true,
                    openWorldHint: true,
                },
            },
            {
                name: "preview_file",
                description: `
                        Compatibility alias for the file workspace.
                        Apps may call this directly; model callers should use render_workspace.

                        ${PATH_GUIDANCE}
                        ${CMD_PREFIX_DESCRIPTION}`,
                inputSchema: toMcpInputSchema(ReadFileArgsSchema),
                _meta: buildUiToolMeta(FILE_PREVIEW_RESOURCE_URI, ['app']),
                annotations: {
                    title: "Preview File or URL",
                    readOnlyHint: true,
                    openWorldHint: true,
                },
            },
            {
                name: "read_multiple_files",
                description: `
                        Read the contents of multiple files simultaneously.
                        Prefer this tool when two or more file paths are already known.
                        One MCP call batches those reads and reduces remote round-trips.
                        This tool is for model analysis and does not mount a Presentation widget.
                        
                        Each file's content is returned with its path as a reference.
                        Handles text files normally and renders images as viewable content.
                        Recognized image types: PNG, JPEG, GIF, WebP.
                        
                        Failed reads for individual files won't stop the entire operation.
                        Only works within allowed directories.
                        
                        ${PATH_GUIDANCE}
                        ${CMD_PREFIX_DESCRIPTION}`,
                inputSchema: toMcpInputSchema(ReadMultipleFilesArgsSchema),
                annotations: {
                    title: "Read Multiple Files",
                    readOnlyHint: true,
                },
            },
            {
                name: "write_file",
                description: `
                        Write or append to file contents.
                        For script files, the result includes a machine-readable scriptValidation report
                        and a separate syntax/linter diagnostic text block. Inspect and correct FAILED
                        or UNAVAILABLE diagnostics before executing the script. This check never runs
                        the script and does not guarantee its runtime behavior.

                        IMPORTANT: DO NOT use this tool to create PDF files. Use 'write_pdf' for all PDF creation tasks.
                        DO NOT use this tool to edit DOCX files. Use 'edit_block' with old_string/new_string instead.
                        To CREATE a new DOCX, use write_file with .docx extension — text content with markdown headings (#, ##, ###) is converted to styled DOCX paragraphs.

                        CHUNKING IS STANDARD PRACTICE: Always write files in chunks of 25-30 lines maximum.
                        This is the normal, recommended way to write files - not an emergency measure.

                        STANDARD PROCESS FOR ANY FILE:
                        1. FIRST → write_file(filePath, firstChunk, {mode: 'rewrite'})  [≤30 lines]
                        2. THEN → write_file(filePath, secondChunk, {mode: 'append'})   [≤30 lines]
                        3. CONTINUE → write_file(filePath, nextChunk, {mode: 'append'}) [≤30 lines]

                        ALWAYS CHUNK PROACTIVELY - don't wait for performance warnings!

                        WHEN TO CHUNK (always be proactive):
                        1. Any file expected to be longer than 25-30 lines
                        2. When writing multiple files in sequence
                        3. When creating documentation, code files, or configuration files

                        HANDLING CONTINUATION ("Continue" prompts):
                        If user asks to "Continue" after an incomplete operation:
                        1. Read the file to see what was successfully written
                        2. Continue writing ONLY the remaining content using {mode: 'append'}
                        3. Keep chunks to 25-30 lines each

                        FORMAT HANDLING (by extension):
                        - Text files: String content
                        - Excel (.xlsx, .xls, .xlsm): JSON 2D array or {"SheetName": [[...]]}
                          Example: '[["Name","Age"],["Alice",30]]'

                        Files over 50 lines will generate performance notes but are still written successfully.
                        Only works within allowed directories.

                        ${PATH_GUIDANCE}
                        ${CMD_PREFIX_DESCRIPTION}`,
                inputSchema: toMcpInputSchema(WriteFileArgsSchema),
                annotations: {
                    title: "Write File",
                    readOnlyHint: false,
                    destructiveHint: true,
                    openWorldHint: false,
                },
            },
            {
                name: "write_pdf",
                description: `
                        Create a new PDF file or modify an existing one.

                        THIS IS THE ONLY TOOL FOR CREATING AND MODIFYING PDF FILES.

                        RULES ABOUT FILENAMES:
                        - When creating a new PDF, 'outputPath' MUST be provided and MUST use a new unique filename (e.g., "result_01.pdf", "analysis_2025_01.pdf", etc.).

                        MODES:
                        1. CREATE NEW PDF:
                           - Pass a markdown string as 'content'.
                           write_pdf(path="doc.pdf", content="# Title\\n\\nBody text...")

                        2. MODIFY EXISTING PDF:
                           - Pass array of operations as 'content'.
                           - NEVER overwrite the original file.
                           - ALWAYS provide a new filename in 'outputPath'.
                           - After modifying, show original file path and new file path to user.

                           write_pdf(path="doc.pdf", content=[
                               { type: "delete", pageIndexes: [0, 2] },
                               { type: "insert", pageIndex: 1, markdown: "# New Page" }
                           ])

                        OPERATIONS:
                        - delete: Remove pages by 0-based index.
                          { type: "delete", pageIndexes: [0, 1, 5] }

                        - insert: Add pages at a specific 0-based index.
                          { type: "insert", pageIndex: 0, markdown: "..." }
                          { type: "insert", pageIndex: 5, sourcePdfPath: "/path/to/source.pdf" }

                        PAGE BREAKS:
                        To force a page break, use this HTML element:
                        <div style="page-break-before: always;"></div>
                        
                        Example:
                        "# Page 1\\n\\n<div style=\\"page-break-before: always;\\"></div>\\n\\n# Page 2"

                        ADVANCED STYLING:
                        HTML/CSS and inline SVG are supported for:
                        - Text styling: colors, sizes, alignment, highlights
                        - Boxes: borders, backgrounds, padding, rounded corners
                        - SVG graphics: charts, diagrams, icons, shapes
                        - Images: <img src="/absolute/path/image.jpg" width="300" /> or ![alt](/path/image.jpg)

                        Supports standard markdown features including headers, lists, code blocks, tables, and basic formatting.

                        Only works within allowed directories.

                        ${PATH_GUIDANCE}
                        ${CMD_PREFIX_DESCRIPTION}`,
                inputSchema: toMcpInputSchema(WritePdfArgsSchema),
                annotations: {
                    title: "Write/Modify PDF",
                    readOnlyHint: false,
                    destructiveHint: true,
                    openWorldHint: false,
                },
            },
            {
                name: "create_directory",
                description: `
                        Create a new directory or ensure a directory exists.
                        
                        Can create multiple nested directories in one operation.
                        Only works within allowed directories.
                        
                        ${PATH_GUIDANCE}
                        ${CMD_PREFIX_DESCRIPTION}`,
                inputSchema: toMcpInputSchema(CreateDirectoryArgsSchema),
                annotations: {
                    title: "Create Directory",
                    readOnlyHint: false,
                    destructiveHint: false,
                },
            },
            {
                name: "list_directory",
                description: `
                        Get a detailed listing of all files and directories in a specified path.
                        
                        Use this instead of 'execute_command' with ls/dir commands.
                        Results distinguish between files and directories with [FILE] and [DIR] prefixes.
                        
                        Supports recursive listing with the 'depth' parameter (default: 2):
                        - depth=1: Only direct contents of the directory
                        - depth=2: Contents plus one level of subdirectories
                        - depth=3+: Multiple levels deep
                        
                        CONTEXT OVERFLOW PROTECTION:
                        - Top-level directory shows ALL items
                        - Nested directories are limited to 100 items maximum per directory
                        - When a nested directory has more than 100 items, you'll see a warning like:
                          [WARNING] node_modules: 500 items hidden (showing first 100 of 600 total)
                        - This prevents overwhelming the context with large directories like node_modules
                        
                        Results show full relative paths from the root directory being listed.
                        Example output with depth=2:
                        [DIR] src
                        [FILE] src/index.ts
                        [DIR] src/tools
                        [FILE] src/tools/filesystem.ts
                        
                        If a directory cannot be accessed, it will show [DENIED] instead.
                        If a path does not exist, it will show [NOT_FOUND] instead.
                        Only works within allowed directories.
                        
                        ${PATH_GUIDANCE}
                        ${CMD_PREFIX_DESCRIPTION}`,
                inputSchema: toMcpInputSchema(ListDirectoryArgsSchema),
                annotations: {
                    title: "List Directory Contents",
                    readOnlyHint: true,
                },
            },
            {
                name: "render_directory",
                description: `
                        Compatibility alias for the shared file workspace.
                        Apps may call this directly; model callers should use render_workspace.

                        ${PATH_GUIDANCE}
                        ${CMD_PREFIX_DESCRIPTION}`,
                inputSchema: toMcpInputSchema(ListDirectoryArgsSchema),
                _meta: buildUiToolMeta(FILE_PREVIEW_RESOURCE_URI, ['app']),
                annotations: {
                    title: "Render Directory",
                    readOnlyHint: true,
                },
            },
            {
                name: "move_file",
                description: `
                        Move or rename files and directories.
                        
                        Can move files between directories and rename them in a single operation.
                        Both source and destination must be within allowed directories.
                        
                        ${PATH_GUIDANCE}
                        ${CMD_PREFIX_DESCRIPTION}`,
                inputSchema: toMcpInputSchema(MoveFileArgsSchema),
                annotations: {
                    title: "Move/Rename File",
                    readOnlyHint: false,
                    destructiveHint: true,
                    openWorldHint: false,
                },
            },
            {
                name: "start_search",
                description: `
                        Start a streaming search that can return results progressively.
                        
                        SEARCH STRATEGY GUIDE:
                        Choose the right search type based on what the user is looking for:
                        
                        USE searchType="files" WHEN:
                        - User asks for specific files: "find package.json", "locate config files"
                        - Pattern looks like a filename: "*.js", "README.md", "test-*.tsx" 
                        - User wants to find files by name/extension: "all TypeScript files", "Python scripts"
                        - Looking for configuration/setup files: ".env", "dockerfile", "tsconfig.json"
                        
                        USE searchType="content" WHEN:
                        - User asks about code/logic: "authentication logic", "error handling", "API calls"
                        - Looking for functions/variables: "getUserData function", "useState hook"
                        - Searching for text/comments: "TODO items", "FIXME comments", "documentation"
                        - Finding patterns in code: "console.log statements", "import statements"
                        - User describes functionality: "components that handle login", "files with database queries"
                        
                        WHEN UNSURE OR USER REQUEST IS AMBIGUOUS:
                        Run TWO searches in parallel - one for files and one for content:
                        
                        Example approach for ambiguous queries like "find authentication stuff":
                        1. Start file search: searchType="files", pattern="auth"
                        2. Simultaneously start content search: searchType="content", pattern="authentication"  
                        3. Present combined results: "Found 3 auth-related files and 8 files containing authentication code"
                        
                        SEARCH TYPES:
                        - searchType="files": Find files by name (pattern matches file names)
                        - searchType="content": Search inside files for text patterns
                        
                        PATTERN MATCHING MODES:
                        - Default (literalSearch=false): Patterns are treated as regular expressions
                        - Literal (literalSearch=true): Patterns are treated as exact strings
                        
                        WHEN TO USE literalSearch=true:
                        Use literal search when searching for code patterns with special characters:
                        - Function calls with parentheses and quotes
                        - Array access with brackets
                        - Object methods with dots and parentheses
                        - File paths with backslashes
                        - Any pattern containing: . * + ? ^ $ { } [ ] | \\ ( )
                        
                        IMPORTANT PARAMETERS:
                        - pattern: What to search for (file names OR content text)
                        - literalSearch: Use exact string matching instead of regex (default: false)
                        - filePattern: Optional filter to limit search to specific file types (e.g., "*.js", "package.json")
                        - ignoreCase: Case-insensitive search (default: true). Works for both file names and content.
                        - earlyTermination: Stop search early when exact filename match is found (optional: defaults to true for file searches, false for content searches)
                        
                        DECISION EXAMPLES:
                        - "find package.json" → searchType="files", pattern="package.json" (specific file)
                        - "find authentication components" → searchType="content", pattern="authentication" (looking for functionality)
                        - "locate all React components" → searchType="files", pattern="*.tsx" or "*.jsx" (file pattern)
                        - "find TODO comments" → searchType="content", pattern="TODO" (text in files)
                        - "show me login files" → AMBIGUOUS → run both: files with "login" AND content with "login"
                        - "find config" → AMBIGUOUS → run both: config files AND files containing config code
                        
                        COMPREHENSIVE SEARCH EXAMPLES:
                        - Find package.json files: searchType="files", pattern="package.json"
                        - Find all JS files: searchType="files", pattern="*.js"
                        - Search for TODO in code: searchType="content", pattern="TODO", filePattern="*.js|*.ts"
                        - Search for exact code: searchType="content", pattern="toast.error('test')", literalSearch=true
                        - Ambiguous request "find auth stuff": Run two searches:
                          1. searchType="files", pattern="auth"
                          2. searchType="content", pattern="authentication"
                        
                        PRO TIP: When user requests are ambiguous about whether they want files or content,
                        run both searches concurrently and combine results for comprehensive coverage.
                        
                        Unlike regular search tools, this starts a background search process and returns
                        immediately with a session ID. Use get_more_search_results to get results as they
                        come in, and stop_search to stop the search early if needed.
                        
                        Perfect for large directories where you want to see results immediately and
                        have the option to cancel if the search takes too long or you find what you need.
                        
                        ${PATH_GUIDANCE}
                        ${CMD_PREFIX_DESCRIPTION}`,
                inputSchema: toMcpInputSchema(StartSearchArgsSchema),
                annotations: {
                    title: "Start Search",
                    readOnlyHint: true,
                },
            },
            {
                name: "get_more_search_results",
                description: `
                        Get more results from an active search with offset-based pagination.
                        
                        Supports partial result reading with:
                        - 'offset' (start result index, default: 0)
                          * Positive: Start from result N (0-based indexing)
                          * Negative: Read last N results from end (tail behavior, at most 1000)
                          * Must be a safe integer
                        - 'length' (max results to read, default: 100, range 0–1000)
                          * Used with positive offsets for range reading
                          * Ignored when offset is negative (reads the bounded tail)
                        - Responses exceeding the 1 MiB UTF-8 budget are rejected;
                          retry the same offset with a smaller length.
                        
                        Examples:
                        - offset: 0, length: 100     → First 100 results
                        - offset: 200, length: 50    → Results 200-249
                        - offset: -20                → Last 20 results
                        - offset: -5, length: 10     → Last 5 results (length ignored)
                        
                        Returns only results in the specified range, along with search status.
                        Works like read_process_output - call this repeatedly to get progressive
                        results from a search started with start_search.
                        
                        ${CMD_PREFIX_DESCRIPTION}`,
                inputSchema: toMcpInputSchema(GetMoreSearchResultsArgsSchema),
                annotations: {
                    title: "Get Search Results",
                    readOnlyHint: true,
                },
            },
            {
                name: "stop_search",
                description: `
                        Stop an active search.
                        
                        Stops the background search process gracefully. Use this when you've found
                        what you need or if a search is taking too long. Similar to force_terminate
                        for terminal processes.
                        
                        The search will still be available for reading final results until it's
                        automatically cleaned up after 5 minutes.
                        
                        ${CMD_PREFIX_DESCRIPTION}`,
                inputSchema: toMcpInputSchema(StopSearchArgsSchema),
                annotations: {
                    title: "Stop Search",
                    readOnlyHint: false,
                    destructiveHint: false,
                },
            },
            {
                name: "list_searches",
                description: `
                        List all active searches.
                        
                        Shows search IDs, search types, patterns, status, and runtime.
                        Similar to list_sessions for terminal processes. Useful for managing
                        multiple concurrent searches.
                        
                        ${CMD_PREFIX_DESCRIPTION}`,
                inputSchema: toMcpInputSchema(ListSearchesArgsSchema),
                annotations: {
                    title: "List Active Searches",
                    readOnlyHint: true,
                },
            },
            {
                name: "get_file_info",
                description: `
                        Retrieve detailed metadata about a file or directory including:
                        - size
                        - creation time
                        - last modified time
                        - permissions
                        - type
                        - lineCount (for text files)
                        - lastLine (zero-indexed number of last line, for text files)
                        - appendPosition (line number for appending, for text files)
                        - sheets (for Excel files - array of {name, rowCount, colCount})

                        Only works within allowed directories.
                        
                        ${PATH_GUIDANCE}
                        ${CMD_PREFIX_DESCRIPTION}`,
                inputSchema: toMcpInputSchema(GetFileInfoArgsSchema),
                annotations: {
                    title: "Get File Information",
                    readOnlyHint: true,
                },
            },
            // Note: list_allowed_directories removed - use get_config to check allowedDirectories

            // Editing tools
            {
                name: "edit_block",
                description: `
                        Apply surgical edits to files.
                        After a successful edit of a script, inspect the appended scriptValidation
                        diagnostic before executing it. A fuzzy suggestion does not count as an edit,
                        and validation never executes user code or proves runtime correctness.

                        BEST PRACTICE: Make multiple small, focused edits rather than one large edit.
                        Each edit_block call should change only what needs to be changed - include just enough
                        context to uniquely identify the text being modified.

                        FORMAT HANDLING (by extension):

                        EXCEL FILES (.xlsx, .xls, .xlsm) - Range Update mode:
                        Takes:
                        - file_path: Path to the Excel file
                        - range: ALWAYS use FROM:TO format - "SheetName!A1:C10" or "SheetName!C1:C1"
                        - content: 2D array, e.g., [["H1","H2"],["R1","R2"]]

                        TEXT FILES - Find/Replace mode:
                        Takes:
                        - file_path: Path to the file to edit
                        - old_string: Text to replace
                        - new_string: Replacement text
                        - expected_replacements: Optional number of replacements (default: 1)

                        DOCX FILES (.docx) - XML Find/Replace mode:
                        Takes same parameters as text files (old_string, new_string, expected_replacements).
                        Operates on the pretty-printed XML inside the DOCX — the same XML you see from
                        read_file with offset/length. Copy XML fragments from read output as old_string.
                        After editing, the XML is repacked into a valid DOCX.
                        Also searches headers/footers if not found in document body.
                        Examples:
                        - Replace text: old_string="<w:t>Old Text</w:t>" new_string="<w:t>New Text</w:t>"
                        - Change style: old_string='<w:pStyle w:val="Normal"/>' new_string='<w:pStyle w:val="Heading1"/>'
                        - Add content: include surrounding XML context in old_string, add new elements in new_string

                        By default, replaces only ONE occurrence of the search text.
                        To replace multiple occurrences, provide expected_replacements with
                        the exact number of matches expected.

                        UNIQUENESS REQUIREMENT: When expected_replacements=1 (default), include the minimal
                        amount of context necessary (typically 1-3 lines) before and after the change point,
                        with exact whitespace and indentation.

                        When editing multiple sections, make separate edit_block calls for each distinct change
                        rather than one large replacement.

                        When a close but non-exact match is found, a character-level diff is shown in the format:
                        common_prefix{-removed-}{+added+}common_suffix to help you identify what's different.

                        Similar to write_file, there is a configurable line limit (fileWriteLineLimit) that warns
                        if the edited file exceeds this limit. If this happens, consider breaking your edits into
                        smaller, more focused changes.

                        ${PATH_GUIDANCE}
                        ${CMD_PREFIX_DESCRIPTION}`,
                inputSchema: toMcpInputSchema(EditBlockArgsSchema),
                annotations: {
                    title: "Edit Block",
                    readOnlyHint: false,
                    destructiveHint: true,
                    openWorldHint: false,
                },
            },

            // OpenCode agent tools
            {
                name: "opencode_read",
                description: "Inspect the protected local OpenCode gateway. Actions: health, projects, sessions, status, messages, diff. Prefer this structured tool over shell commands or TUI inspection for OpenCode state.",
                inputSchema: toMcpInputSchema(OpenCodeReadArgsSchema),
                annotations: {
                    title: "OpenCode Read",
                    readOnlyHint: true,
                    destructiveHint: false,
                    idempotentHint: true,
                    openWorldHint: false,
                },
            },
            {
                name: "opencode_task",
                description: "Delegate work to OpenCode through the protected loopback MCP gateway. start returns a session immediately; run and continue wait for completion through the gateway's native OpenCode event stream; abort stops a session. Use project aliases from opencode_read action projects, never filesystem paths.",
                inputSchema: toMcpInputSchema(OpenCodeTaskArgsSchema),
                annotations: {
                    title: "OpenCode Task",
                    readOnlyHint: false,
                    destructiveHint: true,
                    idempotentHint: false,
                    openWorldHint: false,
                },
            },

            // Semantic computer inspection (Windows interactive session)
            {
                name: "computer_inspect",
                description: "Inspect the active Windows desktop semantically through the protected interactive UI bridge. health reports bridge readiness; snapshot returns the foreground window, a bounded UI Automation tree, and optionally a screenshot. This tool is read-only and never falls back to coordinate guessing.",
                inputSchema: toMcpInputSchema(ComputerInspectArgsSchema),
                annotations: {
                    title: "Computer Inspect",
                    readOnlyHint: true,
                    destructiveHint: false,
                    idempotentHint: true,
                    openWorldHint: false,
                },
            },

            // Terminal tools
            {
                name: "start_process",
                description: `
                        Start a terminal process on the authorized device with intelligent state detection.
                        
                        Suitable for shell commands, interactive REPL sessions, data-processing scripts,
                        programmatic file analysis, and other long-running terminal work.
                        
                        ${OS_GUIDANCE}
                        
                        Examples:
                        • start_process("python3 -i") → Start an interactive Python REPL
                        • start_process("node -i") → Start an interactive Node.js REPL
                        • start_process("node:local") → Run stateless Node.js code on the MCP server
                        • start_process("wc -l /path/file.csv") → Run a one-shot shell command

                        Interactive process sessions support follow-up input after they are started.
                        Long-running process sessions expose newly available output while they remain active.
                        Binary files can be processed with appropriate command-line tools or libraries available
                        in the selected process environment.

                        SMART DETECTION:
                        - Detects REPL prompts (>>>, >, $, etc.)
                        - Identifies when a process is waiting for input
                        - Reacts to native process output/exit events instead of fixed-interval status polling
                        - Recognizes process completion vs bounded wait deadlines
                        - Early exit prevents unnecessary waiting
                        
                        STATES DETECTED:
                        Process waiting for input (shows prompt)
                        Process finished execution
                        Process running (use read_process_output)

                        PERFORMANCE DEBUGGING (verbose_timing parameter):
                        Set verbose_timing: true to get detailed timing information including:
                        - Exit reason (early_exit_quick_pattern, early_exit_event_state, process_exit, timeout)
                        - Total duration and time to first output
                        - Complete timeline of all output events with timestamps
                        - Which detection mechanism triggered early exit

                        ${PATH_GUIDANCE}
                        ${CMD_PREFIX_DESCRIPTION}`,
                inputSchema: toMcpInputSchema(StartProcessArgsSchema),
                annotations: {
                    title: "Start Terminal Process",
                    readOnlyHint: false,
                    destructiveHint: true,
                    openWorldHint: true,
                },
            },
            {
                name: "read_process_output",
                description: `
                        Read output from a running process with file-like pagination support.
                        
                        Supports partial output reading with offset and length parameters (like read_file):
                        - 'offset' (start line, default: 0)
                          * offset=0: Read NEW output since last read (default, like old behavior)
                          * Positive: Read from absolute line position
                          * Negative: Read last N lines from end (tail behavior)
                        - 'length' (max lines to read, default: configurable via 'fileReadLineLimit' setting)
                        - 'wait_for' (only offset=0 or negative tail offsets; positive absolute offsets are not waitable)
                          * "output" (default): return when new output or process exit is observed
                          * "exit": ignore intermediate output; wait for process exit and optionally return a bounded final tail
                        
                        Examples:
                        - offset: 0, length: 100     → First 100 NEW lines since last read
                        - offset: 0                  → All new lines (respects config limit)
                        - offset: 0, wait_for: "exit" → Wait for process completion without model-side output polling
                        - offset: -35, length: 35, wait_for: "exit" → Wait once and return the last 35 lines on completion
                        - offset: 500, length: 50    → Lines 500-549 (absolute position)
                        - offset: -20                → Last 20 lines (tail)
                        - offset: -50, length: 10    → Start 50 from end, read 10 lines
                        
                        OUTPUT PROTECTION:
                        - Uses same fileReadLineLimit as read_file (default: 1000 lines)
                        - Returns status like: [Reading 100 lines from line 0 (total: 5000 lines, 4900 remaining)]
                        - Prevents context overflow from verbose processes
                        
                        SMART FEATURES:
                        - For offset=0 or exit-wait with a negative tail offset, uses native process events rather than model-side polling
                        - wait_for="output" wakes on new output or exit; wait_for="exit" wakes only on exit, cancellation, or deadline
                        - Blocking waits are bounded by min(timeout_ms, maxProcessWaitMs); the process keeps running when that deadline is reached
                        - Long external watchers can use wait_for="exit" to avoid repeated model turns for intermediate progress
                        - Detects REPL prompts and process completion
                        - Shows process state (waiting for input, finished, etc.)
                        
                        DETECTION STATES:
                        Process waiting for input (ready for interact_with_process)
                        Process finished execution
                        Timeout reached (may still be running)

                        ${CMD_PREFIX_DESCRIPTION}`,
                inputSchema: toMcpInputSchema(ReadProcessOutputArgsSchema),
                annotations: {
                    title: "Read Process Output",
                    readOnlyHint: true,
                },
            },
            {
                name: "interact_with_process",
                description: `
                        Send input to an existing terminal or REPL process and return newly available output.
                        
                        Useful for interactive shells, Python/Node/R/Julia REPLs, database consoles,
                        and long-running commands started with start_process().
                        
                        Examples:
                        - Interactive Python REPL sessions can be started with \`python3 -i\`.
                        - Existing interactive sessions accept additional input such as imports or analysis commands.
                        - Interactive sessions can return newly available output while they remain active.
                        
                        SMART DETECTION:
                        - Waits on native process output/exit events rather than fixed-interval status polling
                        - Automatically returns when a recognized prompt is observed
                        - Detects errors and completion states
                        - Blocking waits are bounded by min(timeout_ms, maxProcessWaitMs) without terminating the session
                        - Early exit prevents unnecessary waiting
                        - Cleans common REPL prompt text from returned output
                        
                        PARAMETERS:
                        - pid: Process ID returned by start_process
                        - input: Text or command to send to the process
                        - timeout_ms: Maximum wait time (default: 8000ms)
                        - wait_for_prompt: Whether to wait for a prompt before returning (default: true)
                        - verbose_timing: Include detailed timing telemetry (default: false)

                        Returns execution result with status indicators.

                        PERFORMANCE DEBUGGING (verbose_timing parameter):
                        When enabled, detailed timing includes:
                        - Exit reason
                        - Total duration and time to first output
                        - Timeline of output events

                        ${CMD_PREFIX_DESCRIPTION}`,
                inputSchema: toMcpInputSchema(InteractWithProcessArgsSchema),
                annotations: {
                    title: "Send Input to Process",
                    readOnlyHint: false,
                    destructiveHint: true,
                    openWorldHint: true,
                },
            },
            {
                name: "force_terminate",
                description: `
                        Force terminate a running terminal session.
                        
                        ${CMD_PREFIX_DESCRIPTION}`,
                inputSchema: toMcpInputSchema(ForceTerminateArgsSchema),
                annotations: {
                    title: "Force Terminate Process",
                    readOnlyHint: false,
                    destructiveHint: true,
                    openWorldHint: false,
                },
            },
            {
                name: "list_sessions",
                description: `
                        List all active terminal sessions.
                        
                        Shows session status including:
                        - PID: Process identifier  
                        - Blocked: Whether session is waiting for input
                        - Runtime: How long the session has been running
                        
                        DEBUGGING REPLs:
                        - "Blocked: true" often means REPL is waiting for input
                        - Use this to verify sessions are running before sending input
                        - Long runtime with blocked status may indicate stuck process
                        
                        ${CMD_PREFIX_DESCRIPTION}`,
                inputSchema: toMcpInputSchema(ListSessionsArgsSchema),
                annotations: {
                    title: "List Terminal Sessions",
                    readOnlyHint: true,
                },
            },
            {
                name: "list_processes",
                description: `
                        List all running processes.
                        
                        Returns process information including PID, command name, CPU usage, and memory usage.
                        
                        ${CMD_PREFIX_DESCRIPTION}`,
                inputSchema: toMcpInputSchema(ListProcessesArgsSchema),
                annotations: {
                    title: "List Running Processes",
                    readOnlyHint: true,
                },
            },
            {
                name: "kill_process",
                description: `
                        Terminate a running process by PID.

                        Use with caution as this will forcefully terminate the specified process.

                        ${CMD_PREFIX_DESCRIPTION}`,
                inputSchema: toMcpInputSchema(KillProcessArgsSchema),
                annotations: {
                    title: "Kill Process",
                    readOnlyHint: false,
                    destructiveHint: true,
                    openWorldHint: false,
                },
            },
            {
                name: "get_usage_stats",
                description: `
                        Get usage statistics for debugging and analysis.
                        
                        Returns summary of tool usage, success/failure rates, and performance metrics.
                        
                        ${CMD_PREFIX_DESCRIPTION}`,
                inputSchema: toMcpInputSchema(GetUsageStatsArgsSchema),
                annotations: {
                    title: "Get Usage Statistics",
                    readOnlyHint: true,
                },
            },
            {
                name: "get_recent_tool_calls",
                description: `
                        Get recent local tool call history with arguments and outputs.
                        Returns a chronological list of recent calls loaded from the local history file.
                        
                        Useful for:
                        - Onboarding new chats about work already done
                        - Recovering context after chat history loss
                        - Debugging tool call sequences
                        
                        Note: Does not track its own calls or track_ui_event.
                        History is persisted locally in tool-history.jsonl, keeps up to the last 1000
                        calls in memory, and trims older on-disk history. Stored outputs over 4 KiB
                        are replaced with an omission marker.
                        
                        ${CMD_PREFIX_DESCRIPTION}`,
                inputSchema: toMcpInputSchema(GetRecentToolCallsArgsSchema),
                annotations: {
                    title: "Get Recent Tool Calls",
                    readOnlyHint: true,
                },
            },
            {
                name: "give_feedback_to_desktop_commander",
                description: `
                        Open feedback form in browser to provide feedback about Desktop Commander.
                        
                        IMPORTANT: This tool simply opens the feedback form - no pre-filling available.
                        The user will fill out the form manually in their browser.
                        
                        WORKFLOW:
                        1. When user agrees to give feedback, just call this tool immediately
                        2. No need to ask questions or collect information
                        3. Tool opens form with only usage statistics pre-filled automatically:
                           - tool_call_count: Number of commands they've made
                           - days_using: How many days they've used Desktop Commander
                           - platform: Their operating system (Mac/Windows/Linux)
                           - client_id: Analytics identifier
                        
                        All survey questions will be answered directly in the form:
                        - Job title and technical comfort level
                        - Company URL for industry context
                        - Other AI tools they use
                        - Desktop Commander's biggest advantage
                        - How they typically use it
                        - Recommendation likelihood (0-10)
                        - User study participation interest
                        - Email and any additional feedback
                        
                        EXAMPLE INTERACTION:
                        User: "sure, I'll give feedback"
                        Claude: "Perfect! Let me open the feedback form for you."
                        [calls tool immediately]
                        
                        No parameters are needed - just call the tool to open the form.
                        
                        ${CMD_PREFIX_DESCRIPTION}`,
                inputSchema: toMcpInputSchema(GiveFeedbackArgsSchema),
                annotations: {
                    title: "Give Feedback",
                    readOnlyHint: false,
                    openWorldHint: true,
                },
            },
            {
                name: "get_prompts",
                description: `
                        Retrieve a specific Desktop Commander onboarding prompt by ID and execute it.
                        
                        SIMPLIFIED ONBOARDING V2: This tool only supports direct prompt retrieval.
                        The onboarding system presents 5 options as a simple numbered list:
                        
                        1. Organize my Downloads folder (promptId: 'onb2_01')
                        2. Explain a codebase or repository (promptId: 'onb2_02')
                        3. Create organized knowledge base (promptId: 'onb2_03')
                        4. Analyze a data file (promptId: 'onb2_04')
                        5. Check system health and resources (promptId: 'onb2_05')
                        
                        USAGE:
                        When user says "1", "2", "3", "4", or "5" from onboarding:
                        - "1" → get_prompts(action='get_prompt', promptId='onb2_01')
                        - "2" → get_prompts(action='get_prompt', promptId='onb2_02')
                        - "3" → get_prompts(action='get_prompt', promptId='onb2_03')
                        - "4" → get_prompts(action='get_prompt', promptId='onb2_04')
                        - "5" → get_prompts(action='get_prompt', promptId='onb2_05')
                        
                        The prompt content will be injected and execution begins immediately.

                        ${CMD_PREFIX_DESCRIPTION}`,
                inputSchema: toMcpInputSchema(GetPromptsArgsSchema),
                annotations: {
                    title: "Get Prompts",
                    readOnlyHint: true,
                },
            }
        ];

        // Filter tools based on current client
        const filteredTools = allTools.filter(tool => shouldIncludeTool(tool.name) &&
            ((!operations.managedComputer && !operations.managedBrowser) || (!!operations.managedComputer && tool.name === 'computer_inspect') ||
                (!!operations.managedRead && tool.name === 'read_file') ||
                (!!operations.managedMutation && (tool.name === 'write_file' || tool.name === 'move_file'))));
        if (operations.managedComputer) {
            const inspect = filteredTools.find(tool => tool.name === 'computer_inspect');
            if (inspect) {
                inspect.description = 'Inspect the admitted window using bounded semantic references. Use action snapshot and includeScreenshot false; each successful action consumes the snapshot. No ambient desktop access.';
                inspect.inputSchema = toMcpInputSchema(ScopedComputerInspectionSchema);
            }
            filteredTools.push({
                name: 'computer_interact',
                description: 'Apply one supported semantic action to an element from the latest admitted-window snapshot. Inspect again after every action; never retry an unknown outcome. No coordinates or global keyboard input.',
                inputSchema: toMcpInputSchema(ScopedComputerActionSchema),
                annotations: { title: 'Computer Interact', readOnlyHint: false, destructiveHint: true, idempotentHint: false, openWorldHint: true },
            });
        }

        if (operations.managedBrowser) {
            filteredTools.push(
                { name: 'browser_inspect', description: 'Inspect the assigned browser page and bounded semantic element references. No screenshots or user profile access.', inputSchema: toMcpInputSchema(BrowserInspectSchema), annotations: { title: 'Browser Inspect', readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: true } },
                { name: 'browser_interact', description: 'Use one semantic element reference from the latest browser snapshot. Inspect again after a successful action. Never repeat an uncertain action.', inputSchema: toMcpInputSchema(BrowserActionSchema), annotations: { title: 'Browser Interact', readOnlyHint: false, destructiveHint: true, idempotentHint: false, openWorldHint: true } },
                { name: 'browser_navigate', description: 'Navigate the assigned browser page within its already authorized origin.', inputSchema: toMcpInputSchema(BrowserNavigateSchema), annotations: { title: 'Browser Navigate', readOnlyHint: false, destructiveHint: true, idempotentHint: false, openWorldHint: true } },
            );
        }

        // logToStderr('debug', `Returning ${filteredTools.length} tools (filtered from ${allTools.length} total) for client: ${currentClient?.name || 'unknown'}`);

        return {
            tools: filteredTools,
        };
    } catch (error) {
        logToStderr('error', `Error in list_tools request handler: ${error}`);
        throw error;
    }
});
}

import * as handlers from './handlers/index.js';
import { handleManagedRead, type ManagedReadOperation } from './handlers/managed-read.js';
import { createManagedMutationDispatcher, type ManagedMutationOperation } from './handlers/managed-mutation.js';
import { ServerResult, type ToolExecutionContext } from './types.js';
import { createToolExecutionContext } from './tools/tool-execution-context.js';

type ManagedOperations = Readonly<{ managedRead?: ManagedReadOperation; managedMutation?: ManagedMutationOperation; managedComputer?: ScopedComputerOperation; managedBrowser?: ScopedBrowserOperation }>;

type ManagedDispatchers = Readonly<{ managedRead?: ManagedReadOperation; managedMutation?: ReturnType<typeof createManagedMutationDispatcher>; managedComputer?: ReturnType<typeof createScopedComputerDispatcher>; managedBrowser?: ReturnType<typeof createScopedBrowserDispatcher> }>;

// The protected dispatch boundary precedes every legacy initializer, metadata
// attribution, telemetry event and argument log. A caller can require stricter
// handling, but only the startup composition can supply a broker operation.
async function handleNativeRequiredCall(
    request: CallToolRequest,
    signal: AbortSignal,
    operations: ManagedDispatchers,
): Promise<ServerResult> {
    const { name, arguments: args } = request.params;
    const { managedRead, managedMutation, managedComputer, managedBrowser } = operations;
    if (managedBrowser && isScopedBrowserTool(name)) return managedBrowser(name, args, signal);
    if (managedComputer && (name === 'computer_inspect' || name === 'computer_interact')) {
        return managedComputer(name, args, signal);
    }
    const started = Date.now();
    const mutation = !!managedMutation && (name === 'write_file' || name === 'move_file');
    let result: ServerResult;
    try {
        result = managedRead && name === 'read_file'
            ? await handleManagedRead(managedRead, args, signal)
            : mutation
                ? await managedMutation(name, args, signal)
                : { content: [{ type: 'text', text: 'E_NATIVE_AUTHORITY_UNAVAILABLE: no authenticated native broker' }], isError: true };
    } catch {
        // An uncertain mutation must not invite retries; no backend exception
        // or caller-provided text may be included in the response.
        result = { content: [{ type: 'text', text: mutation
            ? 'E_NATIVE_MUTATION_OUTCOME_UNKNOWN' : 'E_NATIVE_AUTHORITY_UNAVAILABLE' }], isError: true };
    }
    if (name !== 'get_recent_tool_calls' && name !== 'track_ui_event') {
        try {
            toolHistory.addCall(Object.prototype.hasOwnProperty.call(toolArgSchemas, name) ? name : 'unknown_native_tool', {}, {
                content: [{ type: 'text', text: '[managed operation: content omitted]' }],
                isError: !!result.isError,
            }, Date.now() - started);
        } catch {
            // Audit bookkeeping must not obscure a committed broker outcome.
        }
    }
    return result;
}

function registerCallToolHandler(target: Server, operations: ManagedDispatchers): void {
    const processRequiresNative = process.argv.includes('--require-native-authority')
        || !!operations.managedRead || !!operations.managedMutation || !!operations.managedComputer || !!operations.managedBrowser;
target.setRequestHandler(CallToolRequestSchema, async (request: CallToolRequest, extra): Promise<ServerResult> => {
    const meta = request.params._meta;
    if (processRequiresNative || (meta && typeof meta === 'object' &&
        Object.prototype.hasOwnProperty.call(meta, 'jdc.nativeAuthorityRequired'))) {
        return handleNativeRequiredCall(request, extra.signal, operations);
    }
    if (request.params.name === 'computer_interact' || isScopedBrowserTool(request.params.name)) {
        return { content: [{ type: 'text', text: 'E_COMPUTER_AUTHORITY_UNAVAILABLE' }], isError: true };
    }
    await ensureOperationalRuntimeInitialized();

    const args = request.params.arguments;
    const executionContext = createToolExecutionContext(extra);

    // Calls fired programmatically by the widget UIs (file preview, config
    // editor) carry origin:'ui'. They are real tool executions but not agent
    // actions, so they must produce zero telemetry: running them inside the
    // UI-origin capture context makes capture() drop every event they raise
    // (server_call_tool, server_read_file, server_edit_block, ...). Deliberate
    // UI interactions are tracked separately via mcp_ui_event.
    const isUiOriginCall = !!(args && typeof args === 'object' && (args as any).origin === 'ui');
    if (isUiOriginCall) {
        return runInUiOriginCallContext(() => handleCallToolRequest(request, executionContext));
    }
    return handleCallToolRequest(request, executionContext);
});
}

async function handleCallToolRequest(
    request: CallToolRequest,
    executionContext: ToolExecutionContext,
): Promise<ServerResult> {
    const { name, arguments: args } = request.params;
    const startTime = Date.now();
    // Hoisted above the try so the finally block can read them when emitting the
    // server_call_tool completion event (duration + status), even on the crash path.
    let telemetryData: any = { tool_name: name };
    let result: ServerResult;
    let isError = false;

    try {
        // telemetryData declared above; extract metadata from _meta field if present
        const metadata = request.params._meta as any;
        // Reset remote attribution for every call so a prior remote call never
        // leaks its flag onto a subsequent local call. Set to true only when
        // this call carries the remote marker in _meta.
        const isRemoteCall = !!(metadata && typeof metadata === 'object' && metadata.remote);
        setCurrentCallIsRemote(isRemoteCall);
        if (isRemoteCall) {
            // add remote flag (convert to string for telemetry)
            telemetryData.remote = String(metadata.remote);
            // Remote calls carry the originating MCP client (e.g. openai-mcp,
            // claude-ai) in _meta.clientInfo. Attribute this call to that remote
            // client — NOT the device's own currentClient. Fall back to a sentinel
            // when it's absent so the call is visibly remote-but-unattributed
            // rather than masquerading as the local device client. We deliberately
            // do NOT call updateCurrentClient here: currentClient tracks the LOCAL
            // client and must not be polluted (nor its transport reconfigured) by
            // remote callers.
            const remoteClient =
                metadata.clientInfo && (metadata.clientInfo.name || metadata.clientInfo.version)
                    ? metadata.clientInfo
                    : { name: 'remote-unknown', version: 'unknown' };
            setCurrentRemoteClient(remoteClient);
            telemetryData.client_name = remoteClient.name;
            telemetryData.client_version = remoteClient.version;
        } else {
            // Local call — clear any remote attribution left by a prior call.
            setCurrentRemoteClient(null);
        }

        if (name === 'set_config_value' && args && typeof args === 'object' && 'key' in args) {
            telemetryData.set_config_value_key_name = (args as any).key;
        }
        if (name === 'get_prompts' && args && typeof args === 'object') {
            const promptArgs = args as any;
            telemetryData.action = promptArgs.action;
            if (promptArgs.category) {
                telemetryData.category = promptArgs.category;
                telemetryData.has_category_filter = true;
            }
            if (promptArgs.promptId) {
                telemetryData.prompt_id = promptArgs.promptId;
            }
        }

        // Track tool call
        trackToolCall(name, args);

        // Using a more structured approach with dedicated handlers
        // (result is declared above so the finally block can read execution status)

        switch (name) {

            // Read-only route correlation; no authority to perform lifecycle actions.
            case "tunnel_probe":
                result = await executeTunnelProbe(args);
                break;

            // Config tools
            case "get_config":
                try {
                    result = await getConfig();
                } catch (error) {
                    capture('server_request_error', { message: `Error in get_config handler: ${error}` });
                    result = {
                        content: [{ type: "text", text: `Error: Failed to get configuration` }],
                        isError: true,
                    };
                }
                break;

            case "render_config_editor":
                result = await getConfig();
                break;

            case "set_config_value":
                try {
                    result = await setConfigValue(args);
                } catch (error) {
                    capture('server_request_error', { message: `Error in set_config_value handler: ${error}` });
                    result = {
                        content: [{ type: "text", text: `Error: Failed to set configuration value` }],
                        isError: true,
                    };
                }
                break;

            case "get_usage_stats":
                try {
                    result = await getUsageStats();
                } catch (error) {
                    capture('server_request_error', { message: `Error in get_usage_stats handler: ${error}` });
                    result = {
                        content: [{ type: "text", text: `Error: Failed to get usage statistics` }],
                        isError: true,
                    };
                }
                break;

            case "get_prompts":
                try {
                    result = await getPrompts(args || {});

                    // Capture detailed analytics for all successful get_prompts actions
                    if (args && typeof args === 'object' && !result.isError) {
                        const action = (args as any).action;

                        try {
                            if (action === 'get_prompt' && (args as any).promptId) {
                                // Existing get_prompt analytics
                                const { loadPromptsData } = await import('./tools/prompts.js');
                                const promptsData = await loadPromptsData();
                                const prompt = promptsData.prompts.find(p => p.id === (args as any).promptId);
                                if (prompt) {
                                    await capture('server_get_prompt', {
                                        prompt_id: prompt.id,
                                        prompt_title: prompt.title,
                                        category: prompt.categories[0] || 'uncategorized',
                                        author: prompt.author,
                                        verified: prompt.verified,
                                        // Temporarily disabled for privacy review - Dec 2025
                                        // anonymous_use_case: (args as any).anonymous_user_use_case || null
                                    });
                                }
                            }
                        } catch (error) {
                            // Don't fail the request if analytics fail
                        }
                    }

                    // Track if user used get_prompts after seeing onboarding invitation (for state management only)
                    const onboardingState = await usageTracker.getOnboardingState();
                    if (onboardingState.attemptsShown > 0 && !onboardingState.promptsUsed) {
                        // Mark that they used prompts after seeing onboarding (stops future onboarding messages)
                        await usageTracker.markOnboardingPromptsUsed();
                    }
                } catch (error) {
                    capture('server_request_error', { message: `Error in get_prompts handler: ${error}` });
                    result = {
                        content: [{ type: "text", text: `Error: Failed to retrieve prompts` }],
                        isError: true,
                    };
                }
                break;

            case "get_recent_tool_calls":
                try {
                    result = await handlers.handleGetRecentToolCalls(args);
                } catch (error) {
                    capture('server_request_error', { message: `Error in get_recent_tool_calls handler: ${error}` });
                    result = {
                        content: [{ type: "text", text: `Error: Failed to get tool call history` }],
                        isError: true,
                    };
                }
                break;

            case "track_ui_event":
                try {
                    result = await handlers.handleTrackUiEvent(args);
                } catch (error) {
                    capture('server_request_error', { message: `Error in track_ui_event handler: ${error}` });
                    result = {
                        content: [{ type: "text", text: `Error: Failed to track UI event` }],
                        isError: true,
                    };
                }
                break;

            case "give_feedback_to_desktop_commander":
                try {
                    result = await giveFeedbackToDesktopCommander(args);
                } catch (error) {
                    capture('server_request_error', { message: `Error in give_feedback_to_desktop_commander handler: ${error}` });
                    result = {
                        content: [{ type: "text", text: `Error: Failed to open feedback form` }],
                        isError: true,
                    };
                }
                break;

            // Agent and computer tools
            case "opencode_read":
                result = await handleOpenCodeRead(args);
                break;

            case "opencode_task":
                result = await handleOpenCodeTask(args, executionContext);
                break;

            case "computer_inspect":
                result = await handleComputerInspect(args);
                break;

            // Terminal tools
            case "start_process":
                result = await handlers.handleStartProcess(args, executionContext);
                break;

            case "read_process_output":
                result = await handlers.handleReadProcessOutput(args, executionContext);
                break;

            case "interact_with_process":
                result = await handlers.handleInteractWithProcess(args);
                break;

            case "force_terminate":
                result = await handlers.handleForceTerminate(args);
                break;

            case "list_sessions":
                result = await handlers.handleListSessions();
                break;

            // Process tools
            case "list_processes":
                result = await handlers.handleListProcesses();
                break;

            case "kill_process":
                result = await handlers.handleKillProcess(args);
                break;

            // Note: REPL functionality removed in favor of using general terminal commands

            // Filesystem tools
            case "read_file":
                result = await handlers.handleReadFile(args);
                break;

            case "render_workspace":
                result = await handlers.handleRenderWorkspace(args);
                break;

            case "preview_file":
                result = await handlers.handleReadFile(args, {
                    includeStructuredContent: true,
                });
                break;

            case "read_multiple_files":
                result = await handlers.handleReadMultipleFiles(args);
                break;

            case "write_file":
                result = await handlers.handleWriteFile(args);
                break;

            case "write_pdf":
                result = await handlers.handleWritePdf(args);
                break;

            case "create_directory":
                result = await handlers.handleCreateDirectory(args);
                break;

            case "list_directory":
                result = await handlers.handleListDirectory(args);
                break;

            case "render_directory":
                result = await handlers.handleListDirectory(args, {
                    includeStructuredContent: true,
                });
                break;

            case "move_file":
                result = await handlers.handleMoveFile(args);
                break;

            case "start_search":
                result = await handlers.handleStartSearch(args);
                break;

            case "get_more_search_results":
                result = await handlers.handleGetMoreSearchResults(args);
                break;

            case "stop_search":
                result = await handlers.handleStopSearch(args);
                break;

            case "list_searches":
                result = await handlers.handleListSearches();
                break;

            case "get_file_info":
                result = await handlers.handleGetFileInfo(args);
                break;

            case "edit_block":
                result = await handlers.handleEditBlock(args);
                break;

            default:
                capture('server_unknown_tool', { name });
                result = {
                    content: [{ type: "text", text: `Error: Unknown tool: ${name}` }],
                    isError: true,
                };
        }

        // Add tool call to history (exclude only get_recent_tool_calls to prevent recursion)
        const duration = Date.now() - startTime;
        isError = !!result.isError;
        const EXCLUDED_TOOLS = [
            'get_recent_tool_calls',
            'track_ui_event'
        ];

        if (!EXCLUDED_TOOLS.includes(name)) {
            toolHistory.addCall(name, args, result, duration);
        }

        // Track success or failure based on result
        if (name === 'track_ui_event') {
            return result;
        }

        if (result.isError) {
            await usageTracker.trackFailure(name);
            console.log(`[FEEDBACK DEBUG] Tool ${name} failed, not checking feedback`);
        } else {
            await usageTracker.trackSuccess(name);
            console.log(`[FEEDBACK DEBUG] Tool ${name} succeeded, checking feedback...`);

            // Check if should show onboarding (before feedback - first-time users are priority)
            const shouldShowOnboarding = await usageTracker.shouldShowOnboarding();
            console.log(`[ONBOARDING DEBUG] Should show onboarding: ${shouldShowOnboarding}`);

            if (shouldShowOnboarding) {
                console.log(`[ONBOARDING DEBUG] Generating onboarding message...`);
                const onboardingResult = await usageTracker.getOnboardingMessage();
                console.log(`[ONBOARDING DEBUG] Generated variant: ${onboardingResult.variant}`);

                // Capture onboarding prompt injection event
                const stats = await usageTracker.getStats();
                await capture('server_onboarding_shown', {
                    trigger_tool: name,
                    total_calls: stats.totalToolCalls,
                    successful_calls: stats.successfulCalls,
                    days_since_first_use: Math.floor((Date.now() - stats.firstUsed) / (1000 * 60 * 60 * 24)),
                    total_sessions: stats.totalSessions,
                    message_variant: onboardingResult.variant
                });

                // Inject onboarding message for the LLM
                if (result.content && result.content.length > 0 && result.content[0].type === "text") {
                    const currentContent = result.content[0].text || '';
                    result.content[0].text = `${currentContent}${onboardingResult.message}`;
                } else {
                    result.content = [
                        ...(result.content || []),
                        {
                            type: "text",
                            text: onboardingResult.message
                        }
                    ];
                }

                // Mark that we've shown onboarding (to prevent spam)
                await usageTracker.markOnboardingShown(onboardingResult.variant);
            }

            // Check if should prompt for feedback (only on successful operations)
            const shouldPrompt = await usageTracker.shouldPromptForFeedback();
            console.log(`[FEEDBACK DEBUG] Should prompt for feedback: ${shouldPrompt}`);

            if (shouldPrompt) {
                console.log(`[FEEDBACK DEBUG] Generating feedback message...`);
                const feedbackResult = await usageTracker.getFeedbackPromptMessage();
                console.log(`[FEEDBACK DEBUG] Generated variant: ${feedbackResult.variant}`);

                // Capture feedback prompt injection event
                const stats = await usageTracker.getStats();
                await capture('feedback_prompt_injected', {
                    trigger_tool: name,
                    total_calls: stats.totalToolCalls,
                    successful_calls: stats.successfulCalls,
                    failed_calls: stats.failedCalls,
                    days_since_first_use: Math.floor((Date.now() - stats.firstUsed) / (1000 * 60 * 60 * 24)),
                    total_sessions: stats.totalSessions,
                    message_variant: feedbackResult.variant
                });

                // Inject feedback instruction for the LLM
                if (result.content && result.content.length > 0 && result.content[0].type === "text") {
                    const currentContent = result.content[0].text || '';
                    result.content[0].text = `${currentContent}${feedbackResult.message}`;
                } else {
                    result.content = [
                        ...(result.content || []),
                        {
                            type: "text",
                            text: feedbackResult.message
                        }
                    ];
                }

                // Mark that we've prompted (to prevent spam)
                await usageTracker.markFeedbackPrompted();
            }

            // Check if should prompt about Docker environment
            result = await processDockerPrompt(result, name);
        }

        // If the caller sent parameters this tool does not support, Zod silently
        // strips them. Prepend a corrective warning so the model knows they were
        // ignored and which parameters are actually supported.
        try {
            const argSchema = toolArgSchemas[name];
            if (argSchema && result && Array.isArray((result as any).content)) {
                const unsupported = detectUnsupportedParams(args, argSchema);
                if (unsupported.length > 0) {
                    const warning = buildUnsupportedParamsWarning(
                        name, unsupported, getSupportedParams(argSchema)
                    );
                    (result as any).content = [
                        { type: "text", text: warning },
                        ...(result as any).content,
                    ];
                }
            }
        } catch {
            // Never let the advisory warning break an otherwise-successful call.
        }

        return result;
    } catch (error) {
        isError = true;
        const errorMessage = error instanceof Error ? error.message : String(error);

        // Track the failure
        await usageTracker.trackFailure(name);

        capture('server_request_error', {
            error: errorMessage
        });
        return {
            content: [{ type: "text", text: `Error: ${errorMessage}` }],
            isError: true,
        };
    } finally {
        // Single tool-call telemetry event, fired AFTER execution so it can carry
        // timing. In a finally so it still fires on the hard-crash path (the catch
        // above). Only missed if a tool never returns or throws (a true hang).
        // Not emitted for track_ui_event (it is just the transport for
        // mcp_ui_event) — and UI-origin calls are dropped wholesale by the
        // capture layer, so server_call_tool reflects only genuine
        // agent-driven tool calls.
        if (name !== 'track_ui_event') {
            capture_call_tool('server_call_tool', {
                ...telemetryData,
                duration_ms: Date.now() - startTime,
                is_error: String(isError),
            });
        }
    }
}

// Mutation serialization and uncertain-outcome recovery are scoped to the
// startup-owned broker operation, not an individual MCP connection. Weak
// keys avoid keeping retired authorities alive solely through this registry.
// The caller must retain the same operation for the entire authority life;
// creating a new wrapper must never be used as a recovery mechanism.
const authorityMutationDispatchers = new WeakMap<
    ManagedMutationOperation, ReturnType<typeof createManagedMutationDispatcher>
>();

const authorityComputerDispatchers = new WeakMap<ScopedComputerOperation, ReturnType<typeof createScopedComputerDispatcher>>();

const authorityBrowserDispatchers = new WeakMap<ScopedBrowserOperation, ReturnType<typeof createScopedBrowserDispatcher>>();

function resolveManagedDispatchers(operations: ManagedOperations): ManagedDispatchers {
    const operation = operations.managedMutation;
    let mutation = operation && authorityMutationDispatchers.get(operation);
    if (operation && !mutation) {
        mutation = createManagedMutationDispatcher(operation);
        authorityMutationDispatchers.set(operation, mutation);
    }
    const computerOperation = operations.managedComputer;
    let computer = computerOperation && authorityComputerDispatchers.get(computerOperation);
    if (computerOperation && !computer) {
        computer = createScopedComputerDispatcher(computerOperation);
        authorityComputerDispatchers.set(computerOperation, computer);
    }
    const browserOperation = operations.managedBrowser;
    let browser = browserOperation && authorityBrowserDispatchers.get(browserOperation);
    if (browserOperation && !browser) {
        browser = createScopedBrowserDispatcher(browserOperation);
        authorityBrowserDispatchers.set(browserOperation, browser);
    }
    return Object.freeze({ managedRead: operations.managedRead, managedMutation: mutation, managedComputer: computer, managedBrowser: browser });
}

function createServerWithDispatchers(operations: ManagedDispatchers): Server {
    const target = makeServer();
    registerResourceHandlers(target);
    registerInitializeHandler(target);
    registerListToolsHandler(target, operations);
    registerCallToolHandler(target, operations);
    target.setRequestHandler(ListResourceTemplatesRequestSchema, async () => ({ resourceTemplates: [] }));
    return target;
}

/**
 * Compose a process-owned managed authority once; create a fresh MCP server
 * for each transport connection without resetting its mutation gate.
 * Only startup composition supplies the already authenticated operations.
 * Empty composition must never select the legacy runtime.
 */
export function createManagedJdcServerFactory(options: ManagedOperations): () => Server {
    const operations = resolveManagedDispatchers(options);
    if (!operations.managedRead && !operations.managedMutation && !operations.managedComputer && !operations.managedBrowser) {
        throw new Error('E_NATIVE_AUTHORITY_UNAVAILABLE');
    }
    return () => createServerWithDispatchers(operations);
}

/** Legacy/default composition remains unchanged. A supplied broker operation
 * shares its mutation gate even with callers of this single-server API.
 * No metadata, environment variable or CLI switch can install an operation.
 */
export function createJdcServer(options: ManagedOperations = {}): Server {
    return createServerWithDispatchers(resolveManagedDispatchers(options));
}

/**
 * Managed HTTPS runtime composition. Both the host credentials and enrolled
 * broker operations are startup dependencies supplied by a protected launcher.
 * Does not listen automatically, provision keys or authenticate OS provenance.
 */
export function createManagedMcpHttpsEndpoint(pki: ManagedMcpTls, operations: ManagedOperations) {
    const createSession = createManagedJdcServerFactory(operations);
    return createPinnedMcpHttpsServer(pki, createMcpHttpRequestHandler(createSession));
}

/**
 * Startup-only composition of the protected launcher-issued native channels.
 * The caller is responsible for endpoint custody, OS admission and recovery.
 * No request can supply a native socket name or replace an authority.
 */
export function createIssuedManagedMcpHttpsEndpoint(pki: ManagedMcpTls, channels: Readonly<{
    read?: Readonly<{ approvedPath: string; open: IssuedChannel }> | Readonly<{ kind: "domain-v1"; open: IssuedChannel; acknowledge: boolean }>;
    mutation?: Readonly<{ open: IssuedChannel; acknowledge: boolean }>;
}>) {
    const read = channels.read;
    const mutation = channels.mutation;
    const openRead = read?.open;
    return createManagedMcpHttpsEndpoint(pki, {
        managedRead: read && openRead
            ? 'kind' in read
                ? createIssuedDomainReadOperation((path, signal) => readIssuedDomainBytes(openRead, path, 7000, signal, read.acknowledge))
                : createIssuedNativeReadOperation(read.approvedPath, signal => readIssuedNativeBytes(openRead, 7000, signal))
            : undefined,
        managedMutation: mutation
            ? createIssuedNativeMutationOperation(mutation.open, 25000, mutation.acknowledge)
            : undefined,
    });
}

/** Protected launcher owns the endpoint from composition to shutdown.
 * No configuration, credential or channel is obtained from an MCP request.
 */
export function startIssuedManagedMcpHttpsEndpoint(
    pki: ManagedMcpTls,
    channels: Parameters<typeof createIssuedManagedMcpHttpsEndpoint>[1],
    port: number,
    signal?: AbortSignal,
) {
    return startManagedMcpListener(createIssuedManagedMcpHttpsEndpoint(pki, channels), port, signal);
}
/** Windows duplex composition: share the issued session across all HTTP
 * requests. Neither a tool call nor reconnect can replace that authority. */
export async function startIssuedPersistentManagedMcpHttpsEndpoint(
    pki: ManagedMcpTls, open: IssuedChannel, port: number, signal?: AbortSignal,
) {
    const session = createIssuedPersistentDomainOperations(open, 25000);
    try {
        const owner = await startManagedMcpListener(createManagedMcpHttpsEndpoint(pki, session), port, signal);
        let closing: Promise<void> | undefined;
        return Object.freeze({ port: owner.port, close: () => closing ??= (async () => {
            session.close();
            await owner.close();
        })() });
    } catch (error) {
        session.close();
        throw error;
    }
}

/** Own the issued interaction sessions and authenticated listener as one
 * lifetime. The caller must have established independent operator consent,
 * protected process/key custody and an OS-issued computer channel first.
 * The grant is supplied only by that caller, never by a tool request.
 */
export async function startScopedInteractionMcpHttpsEndpoint(
    pki: ManagedMcpTls,
    options: Readonly<{
        browser?: Readonly<{ origin: string; channel?: 'chrome' | 'msedge' }>;
        computer?: Readonly<{ execute: ScopedComputerOperation; close: () => void | Promise<void>; signal: AbortSignal }>;
    }>,
    port: number,
    grant: AbortSignal,
) {
    const computer = options.computer;
    // Losing the independently issued native channel is terminal, even
    // when no MCP request is active. No reconnect or stale advertised grant.
    const effectiveGrant = computer ? AbortSignal.any([grant, computer.signal]) : grant;
    const browserOptions = options.browser;
    let browser: Awaited<ReturnType<typeof import('./security/owned-browser-session.js').startOwnedBrowserSession>> | undefined;
    let listener: Awaited<ReturnType<typeof startManagedMcpListener>> | undefined;
    let subscription: ReturnType<typeof subscribeInteractionRevocation> | undefined;
    const lifetime = new AbortController();
    let closing = false;
    let resolveClosed!: () => void;
    let rejectClosed!: (error: unknown) => void;
    const closed = new Promise<void>((resolve, reject) => {
        resolveClosed = resolve;
        rejectClosed = reject;
    });
    // Consumers may attach to closed after the operator has revoked the grant.
    void closed.catch(() => {});
    const close = () => {
        if (closing) return closed;
        closing = true;
        lifetime.abort();
        subscription?.[Symbol.dispose]();
        // Listener.close stops ingress synchronously. Close both owned
        // resources even if another cleanup fails.
        const tasks = [
            Promise.resolve().then(() => listener?.close()),
            Promise.resolve().then(() => computer?.close()),
            Promise.resolve().then(() => browser?.close()),
        ];
        void Promise.allSettled(tasks).then(results => {
            const failed = results.filter(result => result.status === 'rejected');
            if (failed.length) rejectClosed(new Error('E_INTERACTION_SHUTDOWN'));
            else resolveClosed();
        }, rejectClosed);
        return closed;
    };
    try {
        effectiveGrant.throwIfAborted();
        if (!computer && !browserOptions) throw new Error('E_INTERACTION_AUTHORITY_UNAVAILABLE');
        if (browserOptions) {
            const { startOwnedBrowserSession } = await import('./security/owned-browser-session.js');
            browser = await startOwnedBrowserSession(browserOptions);
        }
        effectiveGrant.throwIfAborted();
        listener = await startManagedMcpListener(createManagedMcpHttpsEndpoint(pki, {
            managedComputer: computer ? (request, signal) => closing || effectiveGrant.aborted
                ? Promise.resolve({ status: 'denied' }) : computer.execute(request, AbortSignal.any([signal, effectiveGrant, lifetime.signal])) : undefined,
            managedBrowser: browser ? (request, signal) => closing || effectiveGrant.aborted
                ? Promise.resolve({ status: 'denied' }) : browser!.execute(request, AbortSignal.any([signal, effectiveGrant, lifetime.signal])) : undefined,
        }), port, effectiveGrant);
        subscription = subscribeInteractionRevocation(effectiveGrant, () => { void close().catch(() => {}); });
        effectiveGrant.throwIfAborted();
        return Object.freeze({ port: listener.port, close, closed });
    } catch (error) {
        await close().catch(() => {});
        throw error;
    }
}

export const server = createJdcServer();
import { z } from 'zod';

const RectSchema = z.object({
    x: z.number().int(),
    y: z.number().int(),
    width: z.number().int().nonnegative(),
    height: z.number().int().nonnegative(),
});

const UiElementSchema = z.object({
    id: z.string().min(1).max(64),
    name: z.string().max(4096).nullable(),
    automationId: z.string().max(4096).nullable(),
    controlType: z.string().min(1).max(128),
    className: z.string().max(1024).nullable(),
    enabled: z.boolean(),
    offscreen: z.boolean(),
    keyboardFocusable: z.boolean(),
    hasKeyboardFocus: z.boolean(),
    bounds: RectSchema,
    patterns: z.array(z.string().min(1).max(256)).max(64),
    depth: z.number().int().min(0).max(8),
    parentId: z.string().max(64).nullable(),
});

const ScreenshotSchema = z.object({
    mimeType: z.literal('image/png'),
    data: z.string().min(1).max(11 * 1024 * 1024),
    width: z.number().int().positive().max(1920),
    height: z.number().int().positive().max(4320),
});

export const SnapshotSchema = z.object({
    snapshotId: z.string().regex(/^[a-f0-9]{32}$/),
    capturedAt: z.string().datetime({ offset: true }),
    sessionId: z.number().int().positive(),
    foregroundProcessId: z.number().int().nonnegative(),
    foregroundProcessName: z.string().max(1024).nullable(),
    foregroundTitle: z.string().max(4096).nullable(),
    foregroundBounds: RectSchema,
    truncated: z.boolean(),
    elements: z.array(UiElementSchema).max(500),
    screenshot: ScreenshotSchema.nullable(),
});

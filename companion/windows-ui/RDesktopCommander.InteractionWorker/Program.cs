using DesktopCommander.UiBridge;

// No public listener or fallback to the read-only bridge. The fixed
// launcher must authenticate and issue the session on its owned channel.
return IssuedWorkerBootstrap.Run(args, CancellationToken.None);

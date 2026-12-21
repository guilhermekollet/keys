// The same executable is the app and, started by launchd with `--agent`, the SSH agent: one
// signature, so the Keychain gives both the keyring's key (see AgentMain).
if CommandLine.arguments.dropFirst().first == "--agent" {
    AgentMain.run()
}
KeysApp.main()

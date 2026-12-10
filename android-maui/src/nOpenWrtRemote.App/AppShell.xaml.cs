using nOpenWrtRemote.App.Views;

namespace nOpenWrtRemote.App;

public partial class AppShell : Shell
{
    public AppShell()
    {
        InitializeComponent();
        Routing.RegisterRoute("pair", typeof(PairRouterPage));
        Routing.RegisterRoute("dashboard", typeof(DashboardPage));
        Routing.RegisterRoute("luci", typeof(RemoteLuciPage));
        Routing.RegisterRoute("ssh", typeof(SshConsolePage));
        Routing.RegisterRoute("install", typeof(InstallRouterPage));
        Routing.RegisterRoute("settings", typeof(SettingsPage));
        Routing.RegisterRoute("macro-editor", typeof(MacroEditorPage));
    }
}

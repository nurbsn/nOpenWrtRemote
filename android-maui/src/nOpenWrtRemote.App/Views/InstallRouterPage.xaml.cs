using nOpenWrtRemote.App.ViewModels;

namespace nOpenWrtRemote.App.Views;

public partial class InstallRouterPage : ContentPage
{
    public InstallRouterPage(InstallRouterViewModel vm)
    {
        InitializeComponent();
        BindingContext = vm;
    }
}

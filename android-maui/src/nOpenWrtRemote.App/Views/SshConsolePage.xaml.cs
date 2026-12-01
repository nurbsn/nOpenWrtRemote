using nOpenWrtRemote.App.ViewModels;

namespace nOpenWrtRemote.App.Views;

public partial class SshConsolePage : ContentPage
{
    private readonly SshConsoleViewModel _vm;

    public SshConsolePage(SshConsoleViewModel vm)
    {
        InitializeComponent();
        _vm = vm;
        BindingContext = vm;
        _vm.PropertyChanged += async (_, e) =>
        {
            if (e.PropertyName == nameof(SshConsoleViewModel.TerminalOutput))
            {
                await Task.Delay(30);
                await TerminalScroll.ScrollToAsync(0, TerminalScroll.ContentSize.Height, false);
            }
        };
    }

    protected override async void OnAppearing()
    {
        base.OnAppearing();
        await _vm.InitializeAsync();
    }

    protected override async void OnDisappearing()
    {
        base.OnDisappearing();
        await _vm.DisconnectAsync();
    }
}

using nOpenWrtRemote.App.ViewModels;

namespace nOpenWrtRemote.App.Views;

public partial class MacroEditorPage : ContentPage
{
    public MacroEditorPage(MacroEditorViewModel vm)
    {
        InitializeComponent();
        BindingContext = vm;
    }
}

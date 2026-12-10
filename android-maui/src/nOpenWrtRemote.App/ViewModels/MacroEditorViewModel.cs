using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using nOpenWrtRemote.App.Services;
using nOpenWrtRemote.Core.Models;

namespace nOpenWrtRemote.App.ViewModels;

public partial class MacroEditorViewModel : ObservableObject, IQueryAttributable
{
    private readonly RouterStoreService _store;
    private string? _editingId;

    public MacroEditorViewModel(RouterStoreService store, LocalizationService loc)
    {
        _store = store;
        Loc = loc;
        RefreshAiPrompt();
    }

    public LocalizationService Loc { get; }

    [ObservableProperty] private string _pageTitle = string.Empty;
    [ObservableProperty] private string _name = string.Empty;
    [ObservableProperty] private string _executeScript = string.Empty;
    [ObservableProperty] private string _statusScript = string.Empty;
    [ObservableProperty] private bool _requireConfirmation;
    [ObservableProperty] private string _aiGoal = string.Empty;
    [ObservableProperty] private string _aiPromptText = string.Empty;
    [ObservableProperty] private string _statusMessage = string.Empty;

    partial void OnAiGoalChanged(string value) => RefreshAiPrompt();
    partial void OnNameChanged(string value) => RefreshAiPrompt();

    public void ApplyQueryAttributes(IDictionary<string, object> query)
    {
        if (query.TryGetValue("macroId", out var raw) && raw is string id && !string.IsNullOrWhiteSpace(id))
        {
            var existing = _store.LoadMacros().FirstOrDefault(m => m.Id == id);
            if (existing is not null)
            {
                _editingId = existing.Id;
                PageTitle = Loc["MacroEditorEditTitle"];
                Name = existing.Name;
                ExecuteScript = existing.ExecuteScript;
                StatusScript = existing.StatusScript;
                RequireConfirmation = existing.RequireConfirmation;
                RefreshAiPrompt();
                return;
            }
        }

        _editingId = null;
        PageTitle = Loc["MacroEditorAddTitle"];
        Name = string.Empty;
        ExecuteScript = string.Empty;
        StatusScript = string.Empty;
        RequireConfirmation = false;
        RefreshAiPrompt();
    }

    private void RefreshAiPrompt()
    {
        string goal = !string.IsNullOrWhiteSpace(AiGoal)
            ? AiGoal.Trim()
            : (!string.IsNullOrWhiteSpace(Name) ? Name.Trim() : "[OPISZ CO MAKRO MA ROBIĆ, np. Włącz/wyłącz sieć gościnną Wi-Fi]");

        AiPromptText =
            $"Napisz dwa krótkie skrypty dla routera OpenWrt (powłoka BusyBox ash, dostępne: uci, ubus, iwinfo, /etc/init.d/*) dla makra: \"{goal}\".\n" +
            "Zwróć dokładnie dwie sekcje bez dodatkowych komentarzy:\n" +
            "1) SKRYPT WYKONYWANY: komendy wykonywane po kliknięciu przycisku (na końcu może wypisać krótki wynik).\n" +
            "2) SKRYPT STATUSU: lekka komenda odczytu stanu, która wypisuje dokładnie jedną linię w formacie:\n" +
            "   ON|tekst   (zielona kontrolka, np. ON|Wł. lub ON|2)\n" +
            "   OFF|tekst  (czerwona kontrolka, np. OFF|Wył.)\n" +
            "   WARN|tekst (żółta kontrolka, np. WARN|Uwaga)\n" +
            "   OK|liczba  (zielona kontrolka, np. OK|14 ms)";
    }

    [RelayCommand]
    private async Task CopyAiPromptAsync()
    {
        await Clipboard.Default.SetTextAsync(AiPromptText);
        StatusMessage = Loc["MacroAiCopiedMsg"];
    }

    [RelayCommand]
    private async Task SaveAsync()
    {
        if (string.IsNullOrWhiteSpace(Name))
        {
            StatusMessage = Loc["MacroNameRequiredMsg"];
            return;
        }
        if (string.IsNullOrWhiteSpace(ExecuteScript))
        {
            StatusMessage = Loc["MacroExecRequiredMsg"];
            return;
        }

        var item = new MacroItem
        {
            Id = _editingId ?? Guid.NewGuid().ToString("N"),
            Name = Name.Trim(),
            ExecuteScript = ExecuteScript.Trim(),
            StatusScript = StatusScript.Trim(),
            RequireConfirmation = RequireConfirmation
        };
        _store.UpsertMacro(item);
        await Shell.Current.GoToAsync("..");
    }

    [RelayCommand]
    private async Task CancelAsync()
    {
        await Shell.Current.GoToAsync("..");
    }
}

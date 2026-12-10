namespace nOpenWrtRemote.Core.Models;

public sealed class MacroItem
{
    public string Id { get; set; } = Guid.NewGuid().ToString("N");
    public string Name { get; set; } = string.Empty;
    public string ExecuteScript { get; set; } = string.Empty;
    public string StatusScript { get; set; } = string.Empty;
    public bool RequireConfirmation { get; set; }
    public string? ConfirmMessage { get; set; }
}

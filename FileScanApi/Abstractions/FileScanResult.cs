namespace FileScanApi.Abstractions
{
    /// <summary>
    /// The outcome of a file scan, regardless of which engine performed it.
    /// </summary>
    public enum ScanStatus
    {
        Clean,      // file passed; safe to use
        Infected,   // threat found; reject the file
        Error       // scanner could not complete; treat as untrusted
    }

    public record FileScanResult(
        ScanStatus Status,
        string? ThreatName,   // null when Clean or Error
        string EngineName,   // "ClamAV", "VirusTotal", etc. — for logging
        string RawResult     // verbatim scanner output — for diagnostics
    );
}

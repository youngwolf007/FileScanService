using FileScanApi.Abstractions;
using nClam;

namespace FileScanApi.Scanning.ClamAv
{
    /// <summary>
    /// Sends file bytes to a running clamd daemon over TCP and interprets the response.
    /// All ClamAV-specific knowledge lives here; nothing outside this class references nClam.
    /// </summary>
    public sealed class ClamAvScanService : IFileScanService
    {
        private readonly ClamClient _client;
        private readonly ILogger<ClamAvScanService> _logger;

        // ClamClient is cheap to construct and internally manages a socket per call,
        // so a single instance shared across requests is fine.
        public ClamAvScanService(IConfiguration config, ILogger<ClamAvScanService> logger)
        {
            _logger = logger;
            var host = config["ClamAV:Host"] ?? "clamav";
            var port = int.Parse(config["ClamAV:Port"] ?? "3310");
            _client = new ClamClient(host, port);
        }

        public async Task<FileScanResult> ScanAsync(
            Stream content,
            string fileName,
            CancellationToken cancellationToken = default)
        {
            _logger.LogInformation("Scanning {FileName} via ClamAV", fileName);

            ClamScanResult raw;
            try
            {
                // nClam streams the content in 4 KB INSTREAM chunks over TCP.
                // clamd scans each chunk and returns a single result line when done.
                raw = await _client.SendAndScanFileAsync(content);
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "ClamAV connection failed for {FileName}", fileName);
                return new FileScanResult(ScanStatus.Error, null, "ClamAV", ex.Message);
            }

            return raw.Result switch
            {
                ClamScanResults.Clean =>
                    new FileScanResult(ScanStatus.Clean, null, "ClamAV", raw.RawResult),

                ClamScanResults.VirusDetected =>
                    new FileScanResult(
                        ScanStatus.Infected,
                        raw.InfectedFiles?.FirstOrDefault()?.VirusName,
                        "ClamAV",
                        raw.RawResult),

                // Covers ClamScanResults.Error and any future enum values
                _ => new FileScanResult(ScanStatus.Error, null, "ClamAV", raw.RawResult)
            };
        }
    }
}

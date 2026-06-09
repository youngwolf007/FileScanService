using FileScanApi.Abstractions;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;

namespace FileScanApi.Controllers
{
    [ApiController]
    [Route("api/[controller]")]
    public sealed class ScanController : ControllerBase
    {
        private readonly IFileScanService _scanner;  // ← only the abstraction
        private readonly ILogger<ScanController> _logger;

        public ScanController(IFileScanService scanner, ILogger<ScanController> logger)
        {
            _scanner = scanner;
            _logger = logger;
        }

        /// <summary>POST /api/scan — accepts a multipart file, returns scan verdict.</summary>
        [HttpPost]
        [RequestSizeLimit(52_428_800)]           // 50 MB hard ceiling at the framework level
        [Consumes("multipart/form-data")]
        public async Task<IActionResult> Scan(
            IFormFile file,
            CancellationToken cancellationToken)
        {
            if (file is null || file.Length == 0)
                return BadRequest(new { error = "No file provided." });

            _logger.LogInformation("Received {FileName} ({Bytes} bytes)", file.FileName, file.Length);

            await using var stream = file.OpenReadStream();

            var result = await _scanner.ScanAsync(stream, file.FileName, cancellationToken);

            // Map the scanner's internal status to an HTTP response.
            // The controller never knows which engine ran — only the outcome.
            return result.Status switch
            {
                ScanStatus.Clean =>
                    Ok(new
                    {
                        fileName = file.FileName,
                        status = "clean",
                        scannedBy = result.EngineName,
                        scannedAt = DateTime.UtcNow
                    }),

                ScanStatus.Infected =>
                    UnprocessableEntity(new
                    {
                        fileName = file.FileName,
                        status = "infected",
                        threat = result.ThreatName,
                        scannedBy = result.EngineName,
                        scannedAt = DateTime.UtcNow
                    }),

                _ =>    // ScanStatus.Error
                    StatusCode(503, new
                    {
                        error = "Scanner unavailable. File was not scanned.",
                        scannedBy = result.EngineName
                    })
            };
        }
    }
}

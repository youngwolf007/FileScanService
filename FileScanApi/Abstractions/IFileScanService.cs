namespace FileScanApi.Abstractions
{
    /// <summary>
    /// Scans a stream of bytes for malware.
    /// Implementations must be safe for concurrent use (registered as Scoped or Singleton).
    /// </summary>
    public interface IFileScanService
    {
        /// <param name="content">Readable, non-seeked stream of the file bytes.</param>
        /// <param name="fileName">Original file name, used for logging only.</param>
        /// <param name="cancellationToken">Respects request cancellation.</param>
        Task<FileScanResult> ScanAsync(
            Stream content,
            string fileName,
            CancellationToken cancellationToken = default);
    }
}

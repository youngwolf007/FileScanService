using FileScanApi.Abstractions;
using FileScanApi.Scanning.ClamAv;

var builder = WebApplication.CreateBuilder(args);

builder.Services.AddControllers();
builder.Services.AddScoped<IFileScanService, ClamAvScanService>();
builder.Services.AddHealthChecks();

var app = builder.Build();
app.MapControllers();
app.MapHealthChecks("/health");
app.Run();
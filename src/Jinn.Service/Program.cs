using System.ServiceProcess;
using Jinn.Core;

ServiceBase.Run(new JinnService());

/// <summary>Runs the firewall from start-up, whether or not anyone is signed in. If it dies, Windows removes its filters and restarts it.</summary>
sealed class JinnService : ServiceBase
{
    Engine? _engine; PipeServer? _pipe;
    public JinnService() { ServiceName = "JinnNetwork"; CanShutdown = true; }
    protected override void OnStart(string[] args) { _engine = new Engine(Engine.GeoData()); _pipe = new PipeServer(_engine); }
    protected override void OnStop() { _pipe?.Dispose(); _engine?.Dispose(); }
    protected override void OnShutdown() => OnStop();
}

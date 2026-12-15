& {
    $ErrorActionPreference = 'Stop'
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    if (([Security.Principal.WindowsPrincipal]::new($identity)).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'Usa PowerShell normal, no administrador.' }
    # Isolated local folder, no previous version required.
    $base = Join-Path ([Environment]::GetFolderPath('LocalApplicationData')) 'CheBinario-Lab'
    $parent = Split-Path -Parent $base
    while ($parent) {
        if ((Get-Item -LiteralPath $parent -Force).Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Ruta con enlace; detener.' }
        $next = Split-Path -Parent $parent
        if ($next -eq $parent) { break }
        $parent = $next
    }
    if (-not (Test-Path -LiteralPath $base)) { New-Item -ItemType Directory -Path $base | Out-Null }
    $item = Get-Item -LiteralPath $base -Force
    if (-not $item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) { throw 'Carpeta de trabajo no valida.' }
    $fw = Join-Path $env:SystemRoot 'Microsoft.NET\Framework64\v4.0.30319'
    $csc = Join-Path $fw 'csc.exe'
    $sig = Get-AuthenticodeSignature -FilePath $csc
    if ($sig.Status -ne 'Valid' -or $sig.SignerCertificate.Subject -notmatch 'Microsoft') { throw 'Firma del compilador no validada.' }
    $d = Get-MpComputerStatus
    if (-not $d.AntivirusEnabled -or -not $d.RealTimeProtectionEnabled -or -not $d.IsTamperProtected) { throw 'Defender no verificado.' }
    if (@(Get-NetFirewallProfile | Where-Object { -not $_.Enabled }).Count -gt 0) { throw 'Firewall no verificado.' }
    $root = Join-Path $base ('PortChime-v101-r2-' + [guid]::NewGuid().ToString('N'))
    $src = Join-Path $root 'Source'
    $out = Join-Path $root 'SandboxInput'
    New-Item -ItemType Directory -Path $src,$out | Out-Null
    $source = Join-Path $src 'Program.cs'
    $manifest = Join-Path $src 'app.manifest'
    $exe = Join-Path $out 'PortChime.exe'
    # Full readable source; no remote downloads.
@'
using System;
using System.Drawing;
using System.Windows.Forms;
using System.Collections.Generic;
using System.Runtime.InteropServices;
using System.ComponentModel;
using System.Text;
using System.Threading.Tasks;
using System.Reflection;
using System.IO;

[assembly: DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
[assembly: AssemblyTitle("PortChime")]
[assembly: AssemblyCompany("CheBinario")]
[assembly: AssemblyProduct("PortChime")]
[assembly: AssemblyVersion("1.0.1.0")]

namespace PortChime
{
    static class Program
    {
        [STAThread]
        static void Main()
        {
            Application.EnableVisualStyles();
            Application.SetCompatibleTextRenderingDefault(false);
            Application.Run(new MainWindow());
        }
    }

    sealed class Preferences
    {
        public bool AutoMonitor=true, Tray=true, Notify=true, Private=false, Sound=false, Spanish=false;
        static string Folder { get { return Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "CheBinario", "PortChime"); } }
        static void CheckPath(string path) {
            for(string part=path; !String.IsNullOrEmpty(part); part=Path.GetDirectoryName(part)) {
                if((File.Exists(part)||Directory.Exists(part)) && (File.GetAttributes(part)&FileAttributes.ReparsePoint)!=0)
                    throw new IOException("Reparse point");
            }
        }
        public static Preferences Load(out bool warning) {
            warning=false;
            try {
                string path=Path.Combine(Folder,"preferences-v1.txt"); CheckPath(path);
                if(!File.Exists(path)) return new Preferences();
                using(var stream=new FileStream(path,FileMode.Open,FileAccess.Read,FileShare.Read)) {
                    if(stream.Length!=6) throw new IOException("Invalid preferences");
                    byte[] data=new byte[6]; int offset=0;
                    while(offset<data.Length) { int n=stream.Read(data,offset,data.Length-offset); if(n==0) throw new IOException(); offset+=n; }
                    foreach(byte b in data) if(b!=48 && b!=49) throw new IOException();
                    return new Preferences { AutoMonitor=data[0]==49, Tray=data[1]==49, Notify=data[2]==49, Private=data[3]==49, Sound=data[4]==49, Spanish=data[5]==49 };
                }
            } catch { warning=true; return new Preferences(); }
        }
        public bool Save() {
            string temporary=null;
            try {
                string path=Path.Combine(Folder,"preferences-v1.txt"); CheckPath(path); Directory.CreateDirectory(Folder); CheckPath(path);
                temporary=Path.Combine(Folder,Guid.NewGuid().ToString("N")+".tmp");
                using(var stream=new FileStream(temporary,FileMode.CreateNew,FileAccess.Write,FileShare.None))
                    foreach(bool value in new[]{AutoMonitor,Tray,Notify,Private,Sound,Spanish}) stream.WriteByte((byte)(value?49:48));
                if(File.Exists(path)) File.Replace(temporary,path,null); else File.Move(temporary,path);
                return true;
            } catch { return false; }
            finally { if(temporary!=null) try { if(File.Exists(temporary)) File.Delete(temporary); } catch {} }
        }
    }

    sealed class UsbEntry { public string Name; public int Problem; }

    static class UsbScanner
    {
        [StructLayout(LayoutKind.Sequential)]
        struct DeviceInfo
        {
            public uint Size;
            public Guid ClassGuid;
            public uint DevInst;
            public IntPtr Reserved;
        }

        [DllImport("setupapi.dll", CharSet=CharSet.Unicode,
            SetLastError=true, ExactSpelling=true)]
        static extern IntPtr SetupDiGetClassDevsW(
            IntPtr guid, string enumerator,
            IntPtr parent, uint flags);

        [DllImport("setupapi.dll", SetLastError=true)]
        static extern bool SetupDiEnumDeviceInfo(
            IntPtr set, uint index, ref DeviceInfo info);

        [DllImport("setupapi.dll", CharSet=CharSet.Unicode,
            SetLastError=true, ExactSpelling=true)]
        static extern bool SetupDiGetDeviceInstanceIdW(
            IntPtr set, ref DeviceInfo info,
            StringBuilder id, uint size, out uint required);

        [DllImport("setupapi.dll", CharSet=CharSet.Unicode,
            SetLastError=true, ExactSpelling=true)]
        static extern bool SetupDiGetDeviceRegistryPropertyW(
            IntPtr set, ref DeviceInfo info,
            uint property, out uint type,
            byte[] buffer, uint size, out uint required);

        [DllImport("setupapi.dll")]
        static extern bool SetupDiDestroyDeviceInfoList(
            IntPtr set);

        [DllImport("cfgmgr32.dll", ExactSpelling=true)]
        static extern uint CM_Get_DevNode_Status(out uint status, out uint problem, uint devInst, uint flags);

        public static Dictionary<string,UsbEntry> Scan()
        {
            var result = new Dictionary<string,UsbEntry>(
                StringComparer.OrdinalIgnoreCase);

            foreach (string category in
                new string[] {"USB","USBSTOR"})
            {
                IntPtr set = SetupDiGetClassDevsW(
                    IntPtr.Zero,category,IntPtr.Zero,6);

                if (set == new IntPtr(-1))
                    throw new Win32Exception(
                        Marshal.GetLastWin32Error());

                try
                {
                    for (uint index=0; ; index++)
                    {
                        DeviceInfo info = new DeviceInfo();
                        info.Size = (uint)Marshal.SizeOf(
                            typeof(DeviceInfo));

                        if (!SetupDiEnumDeviceInfo(
                            set,index,ref info))
                        {
                            int error = Marshal.GetLastWin32Error();

                            if (error == 259)
                                break;

                            throw new Win32Exception(error);
                        }

                        StringBuilder id = new StringBuilder(4096);
                        uint required;

                        if (!SetupDiGetDeviceInstanceIdW(
                            set,ref info,id,
                            (uint)id.Capacity,out required))
                            throw new Win32Exception(
                                Marshal.GetLastWin32Error());

                        byte[] buffer = new byte[4096];
                        uint type;
                        uint size;

                        string name = null;

                        // Prefer FriendlyName, fall back to DeviceDesc (read only).
                        foreach(uint property in new uint[]{12,0}) {
                            if (SetupDiGetDeviceRegistryPropertyW(set,ref info,property,out type,buffer,(uint)buffer.Length,out size)
                                && type==1 && size>0 && size<=buffer.Length && size%2==0) {
                                string candidate=Encoding.Unicode.GetString(buffer,0,(int)size).TrimEnd('\0');
                                if(!String.IsNullOrWhiteSpace(candidate)) { name=candidate; break; }
                            }
                        }

                        uint status, problem;
                        // CR_SUCCESS=0; DN_HAS_PROBLEM=0x400. -1 means status unavailable.
                        int code=-1;
                        if(CM_Get_DevNode_Status(out status,out problem,info.DevInst,0)==0)
                            code=(status & 0x400u)!=0 ? (int)problem : 0;
                        result[id.ToString()] = new UsbEntry { Name=name, Problem=code };
                    }
                }
                finally
                {
                    SetupDiDestroyDeviceInfoList(set);
                }
            }

            return result;
        }
    }

    sealed class ActivityGraph : Control
    {
        readonly long[] stamp = new long[60];
        readonly int[] arrivals = new int[60];
        readonly int[] departures = new int[60];
        long lastSecond = -1;
        public bool Spanish { get; set; }
        static long Now() { return System.Diagnostics.Stopwatch.GetTimestamp() / System.Diagnostics.Stopwatch.Frequency; }
        public ActivityGraph()
        {
            DoubleBuffered = true;
            ResizeRedraw = true;
            Dock = DockStyle.Fill;
            BackColor = Color.FromArgb(25,35,49);
            Reset();
        }
        public void Reset()
        {
            for (int i=0; i<60; i++) { stamp[i]=-1; arrivals[i]=0; departures[i]=0; }
            Invalidate();
        }
        public void AddEvent(bool arrival)
        {
            long now=Now(); int slot=(int)(now%60);
            if(stamp[slot]!=now) { stamp[slot]=now; arrivals[slot]=0; departures[slot]=0; }
            if(arrival) arrivals[slot]++; else departures[slot]++;
            Invalidate();
        }
        public void RefreshClock()
        {
            long now=Now();
            if(lastSecond!=now) { lastSecond=now; Invalidate(); }
        }
        protected override void OnPaint(PaintEventArgs e)
        {
            base.OnPaint(e);
            if(Width<120 || Height<65) return;
            int[] a=new int[12], d=new int[12]; int peak=1;
            long now=Now();
            for(int i=0;i<60;i++) {
                long sec=now-59+i; if(sec<0) continue;
                int slot=(int)(sec%60);
                if(stamp[slot]==sec) { a[i/5]+=arrivals[slot]; d[i/5]+=departures[slot]; }
            }
            for(int i=0;i<12;i++) peak=Math.Max(peak,Math.Max(a[i],d[i]));
            int footerHeight=TextRenderer.MeasureText(e.Graphics,"-60 s",Font).Height+6;
            int headerHeight=TextRenderer.MeasureText(e.Graphics,"Ag",Font).Height+10;
            int baseline=Height-footerHeight, h=baseline-headerHeight;
            if(h<1) return;
            float spacing=(Width-28f)/12f, bar=Math.Max(1,spacing*.28f);
            var green=Color.FromArgb(94,234,212); var orange=Color.SandyBrown;
            string heading=Spanish ? "ACTIVIDAD | ÚLTIMOS 60 SEGUNDOS" : "ACTIVITY | LAST 60 SECONDS";
            string connects=Spanish ? "Conexiones" : "Connections";
            string disconnects=Spanish ? "Desconexiones" : "Disconnections";
            Size headingSize=TextRenderer.MeasureText(e.Graphics,heading,Font);
            Size connectSize=TextRenderer.MeasureText(e.Graphics,connects,Font);
            Size disconnectSize=TextRenderer.MeasureText(e.Graphics,disconnects,Font);
            int right=Width-12-disconnectSize.Width;
            int left=right-12-connectSize.Width;
            TextRenderer.DrawText(e.Graphics,heading,Font,new Rectangle(12,5,Math.Max(1,Width-24),Math.Max(1,headingSize.Height)),Color.Silver,TextFormatFlags.SingleLine|TextFormatFlags.EndEllipsis|TextFormatFlags.NoPrefix);
            if(left>=12+headingSize.Width+12) {
                TextRenderer.DrawText(e.Graphics,connects,Font,new Point(left,5),green);
                TextRenderer.DrawText(e.Graphics,disconnects,Font,new Point(right,5),orange);
            }
            using(var grid=new Pen(Color.FromArgb(51,65,85)))
            using(var gb=new SolidBrush(green))
            using(var ob=new SolidBrush(orange)) {
                for(int i=0;i<3;i++) { int y=baseline-h*i/2; e.Graphics.DrawLine(grid,12,y,Width-12,y); }
                for(int i=0;i<12;i++) {
                    float x=14+i*spacing, ha=h*(float)a[i]/peak, hd=h*(float)d[i]/peak;
                    if(ha>0) e.Graphics.FillRectangle(gb,x,baseline-ha,bar,ha);
                    if(hd>0) e.Graphics.FillRectangle(ob,x+bar+3,baseline-hd,bar,hd);
                }
            }
            TextRenderer.DrawText(e.Graphics,"-60 s",Font,new Point(12,baseline+3),Color.Silver);
            string nowLabel=Spanish ? "Ahora" : "Now";
            int nowWidth=TextRenderer.MeasureText(e.Graphics,nowLabel,Font).Width;
            TextRenderer.DrawText(e.Graphics,nowLabel,Font,new Point(Math.Max(12,Width-12-nowWidth),baseline+3),Color.Silver);
        }
    }

    class MainWindow : Form
    {
        Color bg = Color.FromArgb(13,17,23);
        Color panel = Color.FromArgb(22,30,41);
        Color accent = Color.FromArgb(94,234,212);

        ListView devices = new ListView();
        ListView history = new ListView();

        Label status = new Label();
        readonly Label[] metrics = new Label[4];
        readonly Label[] metricNames = new Label[4];
        Label subtitle, warning;
        Button deviceTab, historyTab;
        bool showHistory = true;
        Button clear, report;
        bool stoppedLive;
        Button settingsButton, compareButton, languageButton;
        readonly System.Diagnostics.Stopwatch sessionClock = new System.Diagnostics.Stopwatch();
        readonly Dictionary<string,DiagnosisRow> sessionStats = new Dictionary<string,DiagnosisRow>(StringComparer.OrdinalIgnoreCase);
        long sessionNumber; bool observedEntries;
        SessionSummary baseline;
        sealed class SessionSummary { public long Number; public bool Gap, Observed; public double Seconds; public int Arrivals, Departures; }
        void ResetSessionStats() {
            sessionStats.Clear(); sessionClock.Reset(); sessionNumber++; observedEntries=monitoring && previous!=null && previous.Count>0 && !scanFailed;
            if(monitoring && previous!=null && !scanFailed) sessionClock.Start();
        }
        void UpdateModeButtons() {
            compareButton.Enabled=!monitoring && stoppedLive;
            UpdateTray();
        }
        Label modeHint;
        readonly ToolTip tips = new ToolTip();
        bool spanish = false;
        Preferences preferences;
        bool preferencesWarning;
        NotifyIcon trayIcon;
        ContextMenuStrip trayMenu;
        ToolStripMenuItem trayOpen, trayToggle, trayExit;
        long lastBalloon=-1;
        bool trayHidden;
        FormWindowState restoreState=FormWindowState.Normal;
        bool settingsOpen;
        bool settingsStartApproved;
        void SetupTray() {
            trayMenu=new ContextMenuStrip();
            trayOpen=new ToolStripMenuItem(); trayToggle=new ToolStripMenuItem(); trayExit=new ToolStripMenuItem();
            trayMenu.Items.AddRange(new ToolStripItem[]{trayOpen,trayToggle,trayExit});
            trayIcon=new NotifyIcon { Icon=Icon ?? SystemIcons.Application, ContextMenuStrip=trayMenu, Visible=true };
            trayOpen.Click+=delegate { RestoreWindow(); };
            trayToggle.Click+=delegate {
                RestoreWindow();
                if(!Enabled || settingsOpen) return;
                if(monitoring) stop.PerformClick(); else start.PerformClick();
            };
            trayExit.Click+=delegate { if(Enabled && !settingsOpen) Close(); };
            trayIcon.DoubleClick+=delegate { RestoreWindow(); };
            trayIcon.BalloonTipClicked+=delegate { RestoreWindow(); };
            Resize+=delegate {
                if(WindowState!=FormWindowState.Minimized) restoreState=WindowState;
                else if(preferences.Tray && !trayHidden && Visible) { trayHidden=true; Hide(); ShowInTaskbar=false; }
            };
            UpdateTray();
        }
        void RestoreWindow() {
            if(IsDisposed || Disposing) return;
            if(trayHidden) { ShowInTaskbar=true; trayHidden=false; Show(); }
            if(WindowState==FormWindowState.Minimized) WindowState=restoreState;
            Activate();
        }
        void UpdateTray() {
            if(trayIcon==null) return;
            trayOpen.Text=T("Open PortChime","Abrir PortChime");
            trayToggle.Text=monitoring?T("Stop monitor","Detener monitor"):T("Start new session","Iniciar nueva sesión");
            trayExit.Text=T("Exit completely","Salir completamente");
            trayIcon.Text="PortChime | "+(monitoring?T("Monitoring","Monitoreando"):T("Stopped","Detenido"));
        }
        void NotifyInstability(RowData data) {
            if(!monitoring || !preferences.Notify || trayIcon==null) return;
            long now=System.Diagnostics.Stopwatch.GetTimestamp();
            if(lastBalloon>=0 && now-lastBalloon<System.Diagnostics.Stopwatch.Frequency*30L) return;
            lastBalloon=now;
            // Notifications never disclose a hardware name, even in non-private mode.
            try { trayIcon.ShowBalloonTip(5000,T("Possible USB instability","Posible inestabilidad USB"),
                T("USB entry ","Entrada USB ")+data.Alias.ToString("000")+T(": repeated disconnections. Open PortChime for details.",": desconexiones repetidas. Abrí PortChime para ver detalles."),ToolTipIcon.Warning); } catch {}
        }
        bool scanFailed = false;
        bool hadScanGap = false;
        string lastScan = "";
        readonly Dictionary<string,int> aliases = new Dictionary<string,int>(StringComparer.OrdinalIgnoreCase);
        int nextAlias = 1;
        sealed class RowData { public string Name; public int Alias; public int Kind; public int Problem; }
        string T(string en,string es) { return spanish ? es : en; }
        int Alias(string key) {
            int value;
            if (!aliases.TryGetValue(key,out value)) { value=nextAlias++; aliases.Add(key,value); }
            return value;
        }
        string DisplayName(RowData data) {
            return preferences.Private ? T("USB entry ","Entrada USB ")+data.Alias.ToString("000") : (data.Name ?? T("USB device (name unavailable)","Dispositivo USB (nombre no disponible)"))+" ["+data.Alias.ToString("000")+"]";
        }
        string EventName(int kind) {
            return kind==0 ? T("Connected","Conectado") : kind==1 ? T("Disconnected","Desconectado") : T("Repeated disconnect","Desconexión repetida");
        }
        string DeviceStatus(RowData data) {
            if(data.Problem<0) return T("Present | status unavailable","Presente | estado no disponible");
            if(data.Problem>0) return T("Present | Windows code ","Presente | código de Windows ")+data.Problem;
            return T("Connected","Conectado");
        }
        void RefreshRows() {
            foreach(ListViewItem item in devices.Items) {
                var data=(RowData)item.Tag;
                item.Text=DisplayName(data); item.SubItems[1].Text=DeviceStatus(data);
            }
            foreach(ListViewItem item in history.Items) {
                var data=(RowData)item.Tag;
                item.SubItems[1].Text=EventName(data.Kind); item.SubItems[2].Text=DisplayName(data);
            }
        }
        void AddDevice(string key,string name,int problem=0) {
            var data=new RowData { Name=name, Alias=Alias(key), Kind=0, Problem=problem };
            var row=new ListViewItem(new string[]{DisplayName(data),DeviceStatus(data)});
            row.Tag=data; devices.Items.Add(row);
        }
        void UpdateStatus() {
            modeHint.Text = !monitoring && !stoppedLive ? T("Ready. Start monitoring.","Listo. Iniciá el monitor.") : stoppedLive ? T("STOPPED: retained results. Start a new session.","DETENIDO: resultados conservados. Iniciá otra sesión.") :
                T("LIVE: local USB entries, not necessarily physical device count.","REAL: entradas USB locales, no necesariamente cantidad de dispositivos físicos.");
            status.Text=!monitoring && !stoppedLive ? T("READY | LOCAL | NO TELEMETRY","LISTO | LOCAL | SIN TELEMETRÍA") : stoppedLive ? T("MONITOR STOPPED | Last scan: ","MONITOR DETENIDO | Última lectura: ")+lastScan :
                scanFailed ? T("Scan failed; list may be stale. Retrying.","Error de lectura; lista posiblemente desactualizada. Reintentando.") :
                previous==null ? T("Reading USB entries...","Leyendo entradas USB...") :
                T("HYBRID MONITOR | Last scan: ","MONITOR HÍBRIDO | Última lectura: ")+lastScan+T(" | Notifications: "," | Notificaciones: ")+notifications + (hadScanGap ? T(" | Scan gap", " | Hubo error de lectura") : "");
        }
        void ApplyLanguage() {
            subtitle.Text=T("USB DEVICE MONITOR | CHEBINARIO","MONITOR USB | CHEBINARIO");
            string[] names={T("USB entries","Entradas USB"),T("Connections","Conexiones"),T("Disconnections","Desconexiones"),T("Possibly unstable","Posible inestabilidad")};
            for(int i=0;i<4;i++) metricNames[i].Text=names[i];
            deviceTab.Text=T("USB devices","Dispositivos USB");
            historyTab.Text=T("Event history","Historial de eventos");
            devices.Columns[0].Text=T("Device","Dispositivo"); devices.Columns[1].Text=T("Status","Estado");
            history.Columns[0].Text=T("Time","Hora"); history.Columns[1].Text=T("Event","Evento"); history.Columns[2].Text=T("Device","Dispositivo");
            start.Text=T("Start monitor","Iniciar monitor"); stop.Text=T("Stop monitor","Detener monitor"); clear.Text=T("Clear history","Limpiar historial");
            report.Text=T("Diagnosis","Diagnóstico");
            tips.SetToolTip(start,T("Read USB entries from Windows; does not read files on the devices.","Lee las entradas USB de Windows; no lee archivos de los dispositivos."));
            tips.SetToolTip(clear,T("Clear events and counters without changing connected devices.","Borra eventos y contadores sin cambiar los dispositivos conectados."));
            settingsButton.Text=T("Settings","Configuración"); compareButton.Text=T("Compare sessions","Comparar sesiones"); UpdateModeButtons();
            languageButton.Text=spanish ? "English" : "Español";
            tips.SetToolTip(languageButton,T("Cambiar a español","Switch to English"));
            graph.Spanish=spanish; graph.Invalidate(); RefreshRows(); UpdateStatus(); UpdateStats(devices.Items.Count);
        }
        void ToggleLanguage() {
            spanish=!spanish;
            preferences.Spanish=spanish;
            ApplyLanguage();
            if(!preferences.Save()) MessageBox.Show(this,T("Language changed, but the preference could not be saved.","Se cambió el idioma, pero no se pudo guardar la preferencia."),"PortChime");
        }
        readonly List<Font> ownedFonts = new List<Font>();
        Font OwnFont(int size,FontStyle style=FontStyle.Regular) {
            var font=new Font("Segoe UI",size,style);
            ownedFonts.Add(font);
            return font;
        }
        protected override void Dispose(bool disposing) {
            try { base.Dispose(disposing); }
            finally {
                if(disposing && ownedFonts!=null) {
                    foreach(Font font in ownedFonts) font.Dispose();
                    ownedFonts.Clear();
                }
            }
        }
        readonly ActivityGraph graph = new ActivityGraph();
        Control BuildMetrics()
        {
            var grid = new TableLayoutPanel { Dock=DockStyle.Fill, ColumnCount=4, RowCount=1 };
            string[] names={"USB entries","Connections","Disconnections","Possibly unstable"};
            Color[] colors={accent,Color.LightSkyBlue,Color.SandyBrown,Color.Gold};
            for(int i=0;i<4;i++) {
                grid.ColumnStyles.Add(new ColumnStyle(SizeType.Percent,25));
                var card=new TableLayoutPanel { Dock=DockStyle.Fill, Margin=new Padding(4,5,4,7), Padding=new Padding(12,7,12,5), BackColor=Color.FromArgb(25,35,49), ColumnCount=1, RowCount=2 };
                card.RowStyles.Add(new RowStyle(SizeType.Absolute,23));
                card.RowStyles.Add(new RowStyle(SizeType.Percent,100));
                metricNames[i]=new Label { Text=names[i], Dock=DockStyle.Fill, ForeColor=Color.Silver, AutoEllipsis=true };
                card.Controls.Add(metricNames[i],0,0);
                metrics[i]=new Label { Text="0", Dock=DockStyle.Fill, ForeColor=colors[i], Font=OwnFont(24,FontStyle.Bold) };
                card.Controls.Add(metrics[i],0,1);
                grid.Controls.Add(card,i,0);
            }
            return grid;
        }

        Button start;
        Button stop;

        System.Windows.Forms.Timer timer =
            new System.Windows.Forms.Timer();

        Dictionary<string,UsbEntry> previous = null;

        bool monitoring = false;
        bool busy = false;

        int added = 0;
        int removed = 0;
        int generation = 0;

        const int WM_DEVICECHANGE = 0x0219;

        bool pendingDeviceChange = false;
        long lastScanStarted = 0;
        long notifications = 0;

        protected override void WndProc(ref Message m)
        {
            base.WndProc(ref m);

            if (!monitoring || IsDisposed || Disposing)
                return;

            if (m.Msg == WM_DEVICECHANGE)
            {
                long kind = m.WParam.ToInt64();

                if (kind == 0x0007 ||
                    kind == 0x8000 ||
                    kind == 0x8004)
                {
                    pendingDeviceChange = true;
                    notifications++;
                }
            }
        }

        readonly Dictionary<string,Queue<long>> disconnects =
            new Dictionary<string,Queue<long>>(
                StringComparer.OrdinalIgnoreCase);

        const int WarningThreshold = 3;

        void PruneDisconnects()
        {
            long now = System.Diagnostics.Stopwatch.GetTimestamp();
            long limit = System.Diagnostics.Stopwatch.Frequency * 60L;

            var expired = new List<string>();

            foreach (var entry in disconnects)
            {
                while (entry.Value.Count > 0 &&
                    now - entry.Value.Peek() >= limit)
                    entry.Value.Dequeue();

                if (entry.Value.Count == 0)
                    expired.Add(entry.Key);
            }

            foreach (string key in expired)
                disconnects.Remove(key);
        }

        int UnstableCount()
        {
            PruneDisconnects();

            int count = 0;

            foreach (var entry in disconnects)
                if (entry.Value.Count >= WarningThreshold)
                    count++;

            return count;
        }

        bool TrackDisconnect(string key)
        {
            PruneDisconnects();

            Queue<long> times;

            if (!disconnects.TryGetValue(key,out times))
            {
                times = new Queue<long>();
                disconnects.Add(key,times);
            }

            times.Enqueue(
                System.Diagnostics.Stopwatch.GetTimestamp());

            while (times.Count > WarningThreshold)
                times.Dequeue();

            return times.Count >= WarningThreshold;
        }

        public MainWindow()
        {
            preferences=Preferences.Load(out preferencesWarning);
            spanish=preferences.Spanish;
            Text = "PortChime | v1.0.1";
            Rectangle area = Screen.PrimaryScreen.WorkingArea;
            MinimumSize = new Size(Math.Min(760,area.Width),Math.Min(620,area.Height));
            Size = new Size(Math.Min(1120,area.Width-20),Math.Min(900,area.Height-12));
            if (area.Width < 1120 || area.Height < 900)
                WindowState = FormWindowState.Maximized;
            Icon = System.Drawing.Icon.ExtractAssociatedIcon(Application.ExecutablePath);
            StartPosition = FormStartPosition.CenterScreen;
            BackColor = bg;
            ForeColor = Color.WhiteSmoke;
            Font = OwnFont(10);

            TableLayoutPanel layout = new TableLayoutPanel();
            layout.Dock = DockStyle.Fill;
            layout.Padding = new Padding(20,12,20,10);
            layout.ColumnCount = 1;
            layout.RowCount = 11;
            layout.ColumnStyles.Add(new ColumnStyle(SizeType.Percent,100));
            layout.RowStyles.Add(new RowStyle(SizeType.Absolute,44));
            layout.RowStyles.Add(new RowStyle(SizeType.Absolute,24));
            layout.RowStyles.Add(new RowStyle(SizeType.Absolute,84));
            layout.RowStyles.Add(new RowStyle(SizeType.Absolute,100));
            layout.RowStyles.Add(new RowStyle(SizeType.Absolute,40));
            layout.RowStyles.Add(new RowStyle(SizeType.Percent,100));
            layout.RowStyles.Add(new RowStyle(SizeType.Absolute,34));
            layout.RowStyles.Add(new RowStyle(SizeType.Absolute,44));
            layout.RowStyles.Add(new RowStyle(SizeType.Absolute,44));
            layout.RowStyles.Add(new RowStyle(SizeType.Absolute,26));
            layout.RowStyles.Add(new RowStyle(SizeType.Absolute,25));

            layout.Controls.Add(LabelFor("PortChime",28,accent),0,0);
            subtitle=LabelFor("",11,Color.Silver);
            layout.Controls.Add(subtitle,0,1);
            layout.Controls.Add(BuildMetrics(),0,2);
            graph.Margin = new Padding(3,6,3,8);
            layout.Controls.Add(graph,0,3);

            SetupList(devices);
            devices.Columns.Add("Device",450);
            devices.Columns.Add("Status",130);
            FitColumns(devices);
            SetupList(history);
            history.Columns.Add("Time",100);
            history.Columns.Add("Event",190);
            history.Columns.Add("Device",350);
            FitColumns(history);

            var tabs = new FlowLayoutPanel { Dock=DockStyle.Fill, WrapContents=false, Margin=new Padding(0) };
            deviceTab=ButtonFor("USB devices");
            historyTab=ButtonFor("Event history");
            tabs.Controls.Add(deviceTab);
            tabs.Controls.Add(historyTab);
            report=ButtonFor("Diagnosis");
            tabs.Controls.Add(report);
            report.Click += delegate { ShowDiagnosis(); };
            compareButton=ButtonFor("Compare sessions"); tabs.Controls.Add(compareButton);
            compareButton.Click += delegate { ShowComparison(); };
            layout.Controls.Add(tabs,0,4);
            var tableHost=new Panel { Dock=DockStyle.Fill, Margin=new Padding(3,0,3,5) };
            tableHost.Controls.Add(devices);
            tableHost.Controls.Add(history);
            layout.Controls.Add(tableHost,0,5);
            deviceTab.Click += delegate { ShowTable(false); };
            historyTab.Click += delegate { ShowTable(true); };

            FlowLayoutPanel tools = new FlowLayoutPanel { Dock=DockStyle.Fill, WrapContents=false, Margin=new Padding(0) };
            FlowLayoutPanel settings = new FlowLayoutPanel { Dock=DockStyle.Fill, WrapContents=false, Margin=new Padding(0) };

            start = ButtonFor("Start USB monitor");
            stop = ButtonFor("Stop monitor");
            clear = ButtonFor("Clear history");
            modeHint=new Label { Dock=DockStyle.Fill, ForeColor=accent, TextAlign=ContentAlignment.MiddleLeft, AutoEllipsis=true };
            warning=new Label { Dock=DockStyle.Fill, ForeColor=Color.Silver, AutoEllipsis=true, TextAlign=ContentAlignment.MiddleLeft };
            warning.Padding=new Padding(6,0,6,0);
            warning.BackColor=panel;
            warning.Margin=new Padding(3,3,3,5);
            layout.Controls.Add(warning,0,6);

            start.Click += async delegate
            {
                if (monitoring) return;

                if(!settingsStartApproved && stoppedLive && (added>0 || removed>0) && MessageBox.Show(T("Start a new session? Current events will be cleared. Save a comparison baseline or report first if needed.","¿Iniciar una sesión nueva? Se borrarán los eventos actuales. Guardá antes la prueba A o el informe si lo necesitás."),"PortChime",MessageBoxButtons.YesNo,MessageBoxIcon.Question)!=DialogResult.Yes) return;
                monitoring = true;
                stoppedLive = false;
                notifications = 0;
                lastBalloon=-1;
                pendingDeviceChange = false;
                lastScanStarted = 0;
                generation++;
                previous = null;
                aliases.Clear(); nextAlias=1; scanFailed=false; hadScanGap=false; lastScan="";
                disconnects.Clear();
                graph.Reset();
                added = 0;
                removed = 0;

                history.Items.Clear();
                devices.Items.Clear();
                ResetSessionStats();
                UpdateStats(0);

                start.Enabled = false;
                stop.Enabled = true;
                UpdateModeButtons();
                UpdateStatus();
                timer.Start();

                await RefreshDevices();
            };

            stop.Click += delegate
            {
                monitoring = false;
                sessionClock.Stop();
                stoppedLive = true;
                generation++;
                start.Enabled = true;
                stop.Enabled = false;
                UpdateModeButtons();
                UpdateStats(devices.Items.Count);
                UpdateStatus();
            };

            clear.Click += delegate
            {
                if((added>0 || removed>0) && MessageBox.Show(T("Clear this session's events and statistics?","¿Borrar los eventos y estadísticas de esta sesión?"),"PortChime",MessageBoxButtons.YesNo,MessageBoxIcon.Question)!=DialogResult.Yes) return;
                history.Items.Clear();
                disconnects.Clear();
                graph.Reset();
                added = 0;
                removed = 0;

                if(monitoring && previous!=null && !scanFailed) hadScanGap=false;
                ResetSessionStats();
                UpdateStatus();
                UpdateStats(devices.Items.Count);
            };

            tools.Controls.Add(start);
            tools.Controls.Add(stop);
            tools.Controls.Add(clear);

            layout.Controls.Add(tools,0,7);
            settingsButton=ButtonFor("Settings"); settingsButton.Click+=delegate { ShowSettings(); };
            settings.Controls.Add(settingsButton);
            languageButton=ButtonFor("Español");
            languageButton.Click+=delegate { ToggleLanguage(); };
            settings.Controls.Add(languageButton);
            layout.Controls.Add(settings,0,8);

            status.Dock = DockStyle.Fill;
            status.ForeColor = Color.Silver;
            status.TextAlign=ContentAlignment.MiddleLeft;
            status.AutoEllipsis=true;
            layout.Controls.Add(modeHint,0,9);
            layout.Controls.Add(status,0,10);

            Controls.Add(layout);

            timer.Interval = 200;

            timer.Tick += async delegate
            {
                if(!trayHidden) graph.RefreshClock();
                UpdateStats(devices.Items.Count);
                if (monitoring)
                {
                    long now =
                        System.Diagnostics.Stopwatch.GetTimestamp();

                    long elapsed = now - lastScanStarted;

                    long fallback =
                        System.Diagnostics.Stopwatch.Frequency * 3L / 2L;

                    if (!busy &&
                        (pendingDeviceChange || elapsed >= fallback))
                        await RefreshDevices();
                }

            };

            FormClosed += delegate
            {
                monitoring = false;
                generation++;
                timer.Stop();
                timer.Dispose();
                if(trayIcon!=null) { trayIcon.Visible=false; trayIcon.Dispose(); }
                if(trayMenu!=null) trayMenu.Dispose();
                tips.Dispose();
            };

            stop.Enabled = false;
            ApplyLanguage();
            ShowTable(false);
            SetupTray();
            Shown+=delegate {
                if(preferencesWarning) MessageBox.Show(this,T("Preferences could not be read. Defaults are in use.","No se pudieron leer las preferencias. Se usan los valores iniciales."),"PortChime");
                if(preferences.AutoMonitor) start.PerformClick();
            };
            timer.Start();
        }

        void ShowTable(bool events)
        {
            showHistory=events;
            devices.Visible=!showHistory;
            history.Visible=showHistory;
            if(showHistory) history.BringToFront(); else devices.BringToFront();
            deviceTab.BackColor=showHistory?panel:Color.FromArgb(40,74,80);
            historyTab.BackColor=showHistory?Color.FromArgb(40,74,80):panel;
            deviceTab.FlatAppearance.BorderSize=showHistory?1:2;
            historyTab.FlatAppearance.BorderSize=showHistory?2:1;
        }

        Label LabelFor(string text,int size,Color color)
        {
            return new Label {
                Text=text, AutoSize=true, ForeColor=color,
                Font=OwnFont(size,FontStyle.Bold)
            };
        }

        Button ButtonFor(string text)
        {
            var button = new Button {
                Text=text, AutoSize=true, MinimumSize=new Size(0,35), Height=35, Padding=new Padding(8,0,8,0), Margin=new Padding(3,3,6,3),
                FlatStyle=FlatStyle.Flat,
                BackColor=panel, ForeColor=accent,
                Cursor=Cursors.Hand
            };
            button.EnabledChanged += delegate {
                button.BackColor=button.Enabled?panel:Color.FromArgb(175,186,198);
                button.Cursor=button.Enabled?Cursors.Hand:Cursors.Default;
            };
            return button;
        }

        bool resizingColumns;
        void ResizeColumns(ListView list) {
            if(resizingColumns || !list.Visible || list.Columns.Count<2) return;
            int width=list.ClientSize.Width;
            if(width<100) return;
            int first=width*(list.Columns.Count==2?72:14)/100;
            int second=list.Columns.Count==2?width-first:width*29/100;
            resizingColumns=true;
            try {
                if(list.Columns[0].Width!=first) list.Columns[0].Width=first;
                if(list.Columns[1].Width!=second) list.Columns[1].Width=second;
                if(list.Columns.Count==3 && list.Columns[2].Width!=width-first-second)
                    list.Columns[2].Width=width-first-second;
            } finally { resizingColumns=false; }
        }
        void FitColumns(ListView list) {
            list.ClientSizeChanged += delegate { ResizeColumns(list); };
            list.VisibleChanged += delegate { ResizeColumns(list); };
            list.HandleCreated += delegate { ResizeColumns(list); };
            ResizeColumns(list);
        }
        void SetupList(ListView list)
        {
            list.Dock = DockStyle.Fill;
            list.View = View.Details;
            list.FullRowSelect = true;
            list.BackColor = panel;
            list.ForeColor = Color.WhiteSmoke;
            list.Font=OwnFont(11);
            list.OwnerDraw = true;
            list.DrawColumnHeader += delegate(object sender, DrawListViewColumnHeaderEventArgs e) {
                using(var brush=new SolidBrush(Color.FromArgb(35,48,64))) e.Graphics.FillRectangle(brush,e.Bounds);
                TextRenderer.DrawText(e.Graphics,e.Header.Text,list.Font,e.Bounds,Color.WhiteSmoke,TextFormatFlags.Left|TextFormatFlags.VerticalCenter|TextFormatFlags.EndEllipsis|TextFormatFlags.NoPrefix);
            };
            list.DrawItem += delegate(object sender, DrawListViewItemEventArgs e) { e.DrawDefault=false; };
            list.DrawSubItem += delegate(object sender, DrawListViewSubItemEventArgs e) {
                Rectangle bounds=e.Bounds;
                if(e.ColumnIndex==0) bounds.Width=list.Columns[0].Width;
                using(var brush=new SolidBrush(e.Item.Selected?Color.FromArgb(43,62,81):panel)) e.Graphics.FillRectangle(brush,bounds);
                TextRenderer.DrawText(e.Graphics,e.SubItem.Text,list.Font,bounds,e.Item.ForeColor,TextFormatFlags.Left|TextFormatFlags.VerticalCenter|TextFormatFlags.EndEllipsis|TextFormatFlags.NoPrefix);
            };
        }

        void Record(string key,string name,bool arrival)
        {
            graph.AddEvent(arrival);
            bool unstable = !arrival && TrackDisconnect(key);
            if(unstable && preferences.Sound) {
                try { System.Media.SystemSounds.Exclamation.Play(); } catch { }
            }
            var data=new RowData { Name=name, Alias=Alias(key), Kind=arrival?0:(unstable?2:1) };
            if(unstable) NotifyInstability(data);
            DiagnosisRow aggregate;
            if(!sessionStats.TryGetValue(key,out aggregate)) {
                aggregate=new DiagnosisRow { Alias=data.Alias }; sessionStats.Add(key,aggregate);
            }
            if(arrival) aggregate.Arrivals++;
            else { aggregate.Departures++; aggregate.LastDeparture=sessionClock.Elapsed.TotalSeconds; }

            var item = new ListViewItem(new string[] {
                DateTime.Now.ToString("HH:mm:ss"),
                EventName(data.Kind),
                DisplayName(data)
            });

            item.Tag=data;
            item.ForeColor = arrival ? accent : (unstable ? Color.Gold : Color.Salmon);

            history.Items.Insert(0,item);

            if (arrival) added++;
            else removed++;

            while (history.Items.Count > 300)
                history.Items.RemoveAt(history.Items.Count-1);
        }

        sealed class DiagnosisRow
        {
            public int Alias;
            public int Arrivals, Departures;
            public double LastDeparture;
        }
        string BuildDiagnosis() {
            var ranked=new List<DiagnosisRow>(sessionStats.Values);
            ranked.Sort(delegate(DiagnosisRow a,DiagnosisRow b) { int cmp=b.Departures.CompareTo(a.Departures); return cmp!=0?cmp:a.Alias.CompareTo(b.Alias); });
            var body=new StringBuilder();
            body.AppendLine("PortChime v1.0.1 | CheBinario");
            body.AppendLine(T("USB DIAGNOSIS | ANONYMIZED SUMMARY","DIAGNÓSTICO USB | RESUMEN ANONIMIZADO"));
            body.AppendLine(T("Source: local observations (if any)","Origen: observaciones locales (si existen)"));
            body.AppendLine(T("Elapsed session seconds: ","Duración de sesión en segundos: ")+(long)sessionClock.Elapsed.TotalSeconds);
            body.AppendLine(T("Connections: ","Conexiones: ")+added+T(" | Disconnections: "," | Desconexiones: ")+removed);
            body.AppendLine(T("Totals cover the whole session since last reset; visible history retains up to 300 events.","Totales de toda la sesión desde el último reinicio; el historial visible conserva hasta 300 eventos."));
            if(hadScanGap || scanFailed) body.AppendLine(T("Warning: scan gap; events may be missing.","Aviso: hubo errores de lectura; pueden faltar eventos."));
            body.AppendLine();
            if(!observedEntries) body.AppendLine(T("No USB entries observed in this session.","No se observaron entradas USB en esta sesión."));
            if(ranked.Count==0) body.AppendLine(T("No changes recorded. This does not prove stability.","Sin cambios registrados. Esto no demuestra estabilidad."));
            foreach(var row in ranked) {
                string label=T("USB entry ","Entrada USB ")+row.Alias.ToString("000");
                body.AppendLine(label+" | "+T("Connections: ","Conexiones: ")+row.Arrivals+T(" | Disconnections: "," | Desconexiones: ")+row.Departures+(row.Departures==0?"":T(" | Last at session second "," | Última en segundo de sesión ")+(long)row.LastDeparture));
            }
            body.AppendLine();
            body.AppendLine(T("WHAT TO CHECK","QUÉ REVISAR"));
            body.AppendLine(T("1. Observe the suspect peripheral during normal use.","1. Observá el periférico sospechoso durante el uso normal."));
            body.AppendLine(T("2. Stop monitoring. Save session A in Compare sessions. Change one cable or port. Start a new session of similar duration, stop it, and compare.","2. Detené el monitor. Guardá la sesión A en Comparar sesiones. Cambiá un cable o puerto. Iniciá una sesión de duración similar, detenela y compará."));
            body.AppendLine(T("3. If several entries disappear together, check a shared hub or connection.","3. Si varias entradas desaparecen juntas, revisá un hub o conexión compartida."));
            body.AppendLine(T("Safely eject storage before disconnecting it.","Expulsá de forma segura las unidades de almacenamiento antes de desconectarlas."));
            body.AppendLine();
            body.AppendLine(T("USB entries may represent multiple interfaces of one device. Intentional unplugging counts. Short events may be missed. This is evidence, not confirmed hardware diagnosis. No device names, IDs, absolute times or PC details are included in this report.","Las entradas pueden representar varias interfaces de un dispositivo. Las desconexiones intencionales cuentan. Pueden perderse eventos breves. Es evidencia, no diagnóstico de hardware confirmado. El informe no incluye nombres, identificadores, horas absolutas ni datos de la PC."));
            return body.ToString();
        }
        void ExportReport(string text) {
            using(var picker=new SaveFileDialog { Filter="Text (*.txt)|*.txt", DefaultExt="txt", AddExtension=true, FileName="PortChime-report.txt", OverwritePrompt=false, RestoreDirectory=true }) {
                if(picker.ShowDialog(this)!=DialogResult.OK) return;
                try { using(var stream=new System.IO.FileStream(picker.FileName,System.IO.FileMode.CreateNew,System.IO.FileAccess.Write,System.IO.FileShare.None)) using(var writer=new System.IO.StreamWriter(stream,new UTF8Encoding(false))) writer.Write(text); }
                catch { MessageBox.Show(T("Could not create the report. Choose a new file name and a writable folder.","No se pudo crear el informe. Elegí un nombre nuevo y una carpeta con permiso de escritura."),"PortChime"); }
            }
        }
        void ShowText(string title,string text,bool export) {
            Rectangle area=Screen.FromControl(this).WorkingArea;
            using(var dialog=new Form { Text=title, StartPosition=FormStartPosition.CenterParent, Size=new Size(Math.Min(790,area.Width-16),Math.Min(560,area.Height-16)), BackColor=bg, ForeColor=Color.WhiteSmoke, Font=Font }) {
                var output=new TextBox { Multiline=true, ReadOnly=true, Dock=DockStyle.Fill, ScrollBars=ScrollBars.Vertical, WordWrap=true, BackColor=panel, ForeColor=Color.WhiteSmoke, Font=Font, Text=text };
                var buttons=new FlowLayoutPanel { Dock=DockStyle.Bottom, Height=48, BackColor=bg };
                var close=ButtonFor(T("Close","Cerrar")); close.Click+=delegate { dialog.Close(); }; buttons.Controls.Add(close);
                if(export) { var save=ButtonFor(T("Export private report","Exportar informe privado")); save.Click+=delegate { ExportReport(text); }; buttons.Controls.Add(save); }
                dialog.Controls.Add(output); dialog.Controls.Add(buttons);
                dialog.Shown+=delegate { output.SelectionStart=0; output.SelectionLength=0; close.Focus(); };
                dialog.ShowDialog(this);
            }
        }
        void ShowDiagnosis() { ShowText(T("PortChime - Diagnosis","PortChime - Diagnóstico"),BuildDiagnosis(),true); }
        SessionSummary Snapshot() { return new SessionSummary { Number=sessionNumber, Gap=scanFailed||hadScanGap, Observed=observedEntries, Seconds=sessionClock.Elapsed.TotalSeconds, Arrivals=added, Departures=removed }; }
        string FormatSummary(SessionSummary x) {
            return T("Duration (s): ","Duración (s): ")+(long)x.Seconds+T(" | Connections: "," | Conexiones: ")+x.Arrivals+T(" | Disconnections: "," | Desconexiones: ")+x.Departures;
        }
        void ShowComparison() {
            if(monitoring || !stoppedLive) return;
            var current=Snapshot();
            using(var dialog=new Form { Text=T("Guided comparison","Comparación guiada"), StartPosition=FormStartPosition.CenterParent, Size=new Size(680,460), BackColor=bg, ForeColor=Color.WhiteSmoke, Font=Font }) {
                var content=new TextBox { Multiline=true, ReadOnly=true, ScrollBars=ScrollBars.Vertical, Dock=DockStyle.Fill, BackColor=panel, ForeColor=Color.WhiteSmoke, Font=Font };
                var buttons=new FlowLayoutPanel { Dock=DockStyle.Bottom, Height=50 };
                var save=ButtonFor(T("Save as A","Guardar como A")); var erase=ButtonFor(T("Clear A","Borrar A")); var close=ButtonFor(T("Close","Cerrar"));
                Action render=delegate {
                    var t=new StringBuilder();
                    t.AppendLine(T("Change ONE cable or port between sessions. Keep other devices unchanged, use the same workload and similar duration. Start recording AFTER changing the cable or port.","Cambiá UN cable o puerto entre sesiones. Mantené los demás dispositivos, usá la misma actividad y duración similar. Iniciá el monitoreo DESPUÉS del cambio."));
                    t.AppendLine(T("Compares aggregate USB entries, not a confirmed physical device identity. Baseline is kept in memory only.","Compara entradas USB en conjunto, no identifica un dispositivo físico con certeza. La prueba A se guarda solo en memoria.")); t.AppendLine();
                    t.AppendLine(T("LOCAL: observed data","LOCAL: datos observados"));
                    if(baseline==null) t.AppendLine(T("No A saved. Save the current session as A, then run a new session B.","No hay prueba A. Guardá la sesión actual como A y realizá una sesión nueva B."));
                    else {
                        t.AppendLine("A: "+FormatSummary(baseline)); t.AppendLine("B: "+FormatSummary(current));
                        if(baseline.Number==current.Number) t.AppendLine(T("Start a different session to compare.","Iniciá una sesión diferente para comparar."));
                        else if(!baseline.Observed || !current.Observed) t.AppendLine(T("Not comparable: no USB entries observed in one or both sessions.","No comparables: no se observaron entradas USB en una o ambas sesiones."));
                        else if(baseline.Gap||current.Gap||baseline.Seconds<60||current.Seconds<60||Math.Max(baseline.Seconds,current.Seconds)>1.25*Math.Min(baseline.Seconds,current.Seconds)) t.AppendLine(T("Not comparable: use at least 60 seconds each, similar durations and no scan gaps. Repeat with longer sessions for useful evidence.","No comparables: mínimo 60 segundos cada una, duraciones similares y sin errores de lectura. Repetí con sesiones más largas para obtener evidencia útil."));
                        else {
                            double ar=baseline.Departures*60.0/baseline.Seconds, br=current.Departures*60.0/current.Seconds;
                            t.AppendLine(T("Disconnections per minute: ","Desconexiones por minuto: ")+ar.ToString("0.00")+" / "+br.ToString("0.00"));
                            t.AppendLine(T("Compare observed rates and repeat the test; differences do not prove the cause.","Compará las tasas observadas y repetí la prueba; las diferencias no demuestran la causa."));
                        }
                    }
                    t.AppendLine(); t.AppendLine(T("Current: ","Actual: ")+FormatSummary(current)); content.Text=t.ToString(); content.SelectionLength=0;
                };
                save.Click+=delegate { baseline=current; render(); }; erase.Click+=delegate { baseline=null; render(); }; close.Click+=delegate { dialog.Close(); };
                buttons.Controls.Add(save); buttons.Controls.Add(erase); buttons.Controls.Add(close); dialog.Controls.Add(content); dialog.Controls.Add(buttons); render(); dialog.Shown+=delegate { close.Focus(); }; dialog.ShowDialog(this);
            }
        }
        void ShowSettings() {
            if(settingsOpen) return;
            settingsOpen=true;
            bool applyAuto=false;
            try {
                Rectangle area=Screen.FromControl(this).WorkingArea;
                using(var dialog=new Form { Text=T("Settings and help","Configuración y ayuda"), StartPosition=FormStartPosition.CenterParent, Size=new Size(Math.Min(640,area.Width-16),Math.Min(570,area.Height-16)), BackColor=bg, ForeColor=Color.WhiteSmoke, Font=Font }) {
                    var flow=new FlowLayoutPanel { Dock=DockStyle.Fill, FlowDirection=FlowDirection.TopDown, WrapContents=false, AutoScroll=true, Padding=new Padding(15) };
                    var auto=new CheckBox { Text=T("Automatic monitoring","Monitoreo automático"), Checked=preferences.AutoMonitor, AutoSize=true };
                    var tray=new CheckBox { Text=T("Minimize to system tray","Minimizar junto al reloj de Windows"), Checked=preferences.Tray, AutoSize=true };
                    var notify=new CheckBox { Text=T("Notify repeated disconnections","Notificar desconexiones repetidas"), Checked=preferences.Notify, AutoSize=true };
                    var p=new CheckBox { Text=T("Hide USB names","Ocultar nombres USB"), Checked=preferences.Private, AutoSize=true };
                    var a=new CheckBox { Text=T("Sound on repeated disconnections","Sonido ante desconexiones repetidas"), Checked=preferences.Sound, AutoSize=true };
                    var test=ButtonFor(T("Test sound","Probar sonido")); test.Click+=delegate { try { System.Media.SystemSounds.Exclamation.Play(); } catch {} };
                    var reset=ButtonFor(T("Restore settings defaults","Restablecer ajustes")); reset.Click+=delegate { auto.Checked=true; tray.Checked=true; notify.Checked=true; p.Checked=false; a.Checked=false; };
                    var help=new Label { AutoSize=true, MaximumSize=new Size(Math.Max(200,dialog.ClientSize.Width-55),0), Text=T("Changing automatic monitoring starts or stops the monitor on Save and sets the next launch behavior. It does not launch PortChime at Windows sign-in. Minimize keeps it running; closing or Exit stops it. Notifications contain only aliases and may be suppressed by Windows. Names are local. Reports omit device identifiers. Windows problem codes are shown in the device list when available. Power-only USB connections may not be detected. Session data stays in memory.","Cambiar el monitoreo automático inicia o detiene el monitor al guardar y define el comportamiento de la próxima apertura. No inicia con Windows. Minimizar mantiene el monitor; cerrar o Salir lo termina. Las notificaciones solo muestran alias y Windows puede silenciarlas. Los nombres son locales. Los informes omiten identificadores. Los códigos de problema de Windows aparecen en la lista cuando están disponibles. Puede no detectarse un USB de solo carga. La sesión queda en memoria.") };
                    var save=ButtonFor(T("Save settings","Guardar configuración")); save.Click+=delegate {
                        bool changedAuto=preferences.AutoMonitor!=auto.Checked;
                        if(changedAuto && auto.Checked && !monitoring && stoppedLive && (added>0 || removed>0) &&
                           MessageBox.Show(dialog,T("Start a new session? Current events will be cleared. Save a report first if needed.","¿Iniciar una sesión nueva? Se borrarán los eventos actuales. Guardá antes un informe si lo necesitás."),"PortChime",MessageBoxButtons.YesNo,MessageBoxIcon.Question)!=DialogResult.Yes) return;
                        applyAuto=changedAuto;
                        preferences.AutoMonitor=auto.Checked; preferences.Tray=tray.Checked; preferences.Notify=notify.Checked;
                        preferences.Private=p.Checked; preferences.Sound=a.Checked;
                        ApplyLanguage();
                        if(!preferences.Save()) MessageBox.Show(dialog,T("Settings apply now, but could not be saved to disk.","Los ajustes se aplicaron, pero no pudieron guardarse en disco."),"PortChime");
                        dialog.Close();
                    };
                    var cancel=ButtonFor(T("Cancel","Cancelar")); cancel.Click+=delegate { dialog.Close(); };
                    foreach(Control control in new Control[]{auto,tray,notify,p,a,test,reset,help,save,cancel}) flow.Controls.Add(control);
                    dialog.Controls.Add(flow); dialog.ShowDialog(this);
                }
            } finally { settingsOpen=false; }
            // The modal dialog must be closed before invoking the main form buttons.
            if(applyAuto) {
                if(!preferences.AutoMonitor && monitoring) stop.PerformClick();
                else if(preferences.AutoMonitor && !monitoring) {
                    settingsStartApproved=true;
                    try { start.PerformClick(); } finally { settingsStartApproved=false; }
                }
            }
        }

        void UpdateStats(int count)
        {
            metrics[0].Text = (monitoring || stoppedLive) && (previous==null || scanFailed) ? "--" : count.ToString();
            metrics[1].Text = added.ToString();
            metrics[2].Text = removed.ToString();
            int unstable=UnstableCount();
            metrics[3].Text = unstable.ToString();
            if((monitoring || stoppedLive) && scanFailed) {
                warning.ForeColor=Color.Gold;
                warning.Text=T("Scan interrupted. Events may have been missed.","Lectura interrumpida. Pueden faltar eventos.");
                return;
            }
            warning.ForeColor=unstable>0?Color.Gold:Color.Silver;
            warning.Text=unstable>0 ? T("Warning: same USB entry disconnected 3 times in 60 s. Check cable, port or driver.","Alerta: una entrada se desconectó 3 veces en 60 s. Revisar cable, puerto o controlador.") : T("No repeated disconnections detected in this session window.","Sin desconexiones repetidas detectadas en la ventana actual.");
        }

        async Task RefreshDevices()
        {
            if (busy || !monitoring || IsDisposed)
                return;

            busy = true;
            pendingDeviceChange = false;
            lastScanStarted =
                System.Diagnostics.Stopwatch.GetTimestamp();
            int session = generation;

            try
            {
                var current = await Task.Run(
                    new Func<Dictionary<string,UsbEntry>>(
                        UsbScanner.Scan));

                if (IsDisposed || Disposing ||
                    !monitoring || generation != session)
                    return;

                bool changed = previous == null || scanFailed;

                if (previous != null && !scanFailed)
                {
                    foreach (var device in current)
                    {
                        if (!previous.ContainsKey(device.Key))
                        {
                            Record(device.Key,device.Value.Name,true);
                            changed = true;
                        }
                        else if (previous[device.Key].Name != device.Value.Name || previous[device.Key].Problem != device.Value.Problem) changed = true;
                    }

                    foreach (var device in previous)
                    {
                        if (!current.ContainsKey(device.Key))
                        {
                            Record(device.Key,device.Value.Name,false);
                            changed = true;
                        }
                    }
                }

                previous = current;
                if(current.Count>0) observedEntries=true;
                if(!sessionClock.IsRunning) sessionClock.Start();

                if (changed)
                {
                    devices.BeginUpdate();

                    try
                    {
                        devices.Items.Clear();

                        foreach (var device in current)
                            AddDevice(device.Key,device.Value.Name,device.Value.Problem);
                    }
                    finally
                    {
                        devices.EndUpdate();
                    }
                }

                scanFailed=false; lastScan=DateTime.Now.ToString("HH:mm:ss");
                UpdateStats(current.Count); UpdateStatus();
            }
            catch
            {
                if (!IsDisposed && !Disposing &&
                    monitoring && generation == session)
                    {
                        // A failed initial scan is visible, but is not a gap in an established observation period.
                        if(previous!=null && sessionClock.IsRunning) hadScanGap=true;
                        scanFailed=true; UpdateStatus(); UpdateStats(devices.Items.Count);
                    }
            }
            finally
            {
                busy = false;
            }
        }
    }
}
'@ | Set-Content -LiteralPath $source -Encoding UTF8
@'
<?xml version="1.0" encoding="utf-8"?>
<assembly xmlns="urn:schemas-microsoft-com:asm.v1" manifestVersion="1.0">
  <assemblyIdentity version="1.0.1.0" name="CheBinario.PortChime" type="win32" />
  <trustInfo xmlns="urn:schemas-microsoft-com:asm.v3"><security><requestedPrivileges>
    <requestedExecutionLevel level="asInvoker" uiAccess="false" />
  </requestedPrivileges></security></trustInfo>
</assembly>
'@ | Set-Content -LiteralPath $manifest -Encoding UTF8
    # Normalize source bytes before comparing with the reviewed copy.
    $normalized = [IO.File]::ReadAllText($source).Replace("`r`n","`n").TrimEnd("`r","`n").Replace("`n","`r`n") + "`r`n"
    [IO.File]::WriteAllText($source,$normalized,[Text.UTF8Encoding]::new($true))
    if ((Get-FileHash -LiteralPath $source -Algorithm SHA256).Hash -ne '1CE6356AF1BD46870A0BF1AAD605DDBC40FB127AA5C9F4B20304AF5BA6AC6BCC') { throw 'Fuente nueva distinta a la revisada.' }
    $refs = @()
    foreach ($dll in @('mscorlib.dll','System.dll','System.Core.dll','System.Drawing.dll','System.Windows.Forms.dll')) {
        $ref = Join-Path $fw $dll
        if (-not (Test-Path -LiteralPath $ref -PathType Leaf)) { throw 'Biblioteca local faltante.' }
        $refs += "/reference:$ref"
    }
    # Embedded ICO resource only; no executable code in this base64.
    $icon = Join-Path $src 'PortChime.ico'
    [IO.File]::WriteAllBytes($icon,[Convert]::FromBase64String(@'
AAABAAYAEBAAAAAAIACnAgAAZgAAACAgAAAAACAArwUAAA0DAAAwMAAAAAAgACUIAAC8CAAAQEAAAAAAIABfCwAA4RAAAICAAAAAACAAqRQAAEAcAAAAAAAAAAAgAJ0GAADpMAAAiVBORw0KGgoAAAANSUhEUgAAABAAAAAQCAYAAAAf8/9hAAACbklEQVR4nG2TQWjcVRDGfzPzdrPNJko3iUGqi3qRJCCklRbU3ryIoIV6UhDjQby0UDCUIr0VtdccS2KPObSF3hQFPRS8VAkGTduLRS1YS7Jkizb57/7fjIfdJI3JB8MbHrwffPO+EfpqNKdOCn4kQIkQ9pNIAKEuy6v3VhYBBLCRZybmxewDiN5VxNaDXr8HJ0Qur649oe9Jozn5jopeCc8ZgAgkGeFBuCMibIN3FKqWyig/UsKPQbiIkIuODR4at1e+vGBH585Zqh+wyNkQNeDxkiCc4JgCDigCUWbGXpsmDQ0y+OzTjExPkosOooroHh8qiOuOJ6cyXKd54nVaP63QvvUbz737JqpGLgrKjaJv53+UbVMRSMXorD9k6fwcv16cB3e82+XJF5+nMT1BLjpoSr3h9pV24QJEldpTIwyMHgSCzfU2L53/mFx0+P7tU+Siiw1UsAO1fQB9cvGghYggKfHqwgWKVpu8WfDC+29x6I3j/Hn9O/765ge0XtsBiAje6SKmTM3OkIbrEHB38SvWl+8w+ckMhz8/w83Tn9G+fRetVgiPLUDv7zutNq2f7zA1+yGEs/TpHA9u/EgaGmT15i9EBL9f+5ba2EG0WiVyRhrNiS9U9GyE5yiz1cZHqI01AHh072+6D/9BzPBuSeSM1QaIiCwi5uGXEhGG4ARISmzcX+XfP+4DYAPVfiodSbbd9z17RFiSiCUQBUrcs1YSVq30jHlAOLv2oycXkYoGS7o2PnQlcr4qaknMTEQNxEBMVE3U+ufjZRXP5dfVXL+8lQgdbU7MgLwMoR57928rsIp4RCyvDcsCKyud/wD1wAroBkJ2NgAAAABJRU5ErkJggolQTkcNChoKAAAADUlIRFIAAAAgAAAAIAgGAAAAc3p69AAABXZJREFUeJy1l1tsXFcVhr+19z5nPPZ4fKshcZyLm2lInZRGqiClqQQEUUErEZUGJJBaaNSKBx4qVVAeKA88QIOQEA9AX6oiKnihCJAqRIPggdKbqgJtQy5u0iROHNzEtT12bI9nztl78XDGUzu+xg1LWprLPmevf6/Lv9YW3hcBdO5HZ6lUTGdjx3UQsVGYGHyzPO8vA4Q5o/ONu67NNz+s8GWBEhDr+8+szzioCqkoZxF5jmn/i9HRgStzIGTuyw1bdm5Uld8Z6+5QDajqyjtfMxBBjCH49ISKHBw7f/w4YAQwpVIpGq+6v4uN9qpPaiC2Dux6iqKainWxBn8uUbltcuh42QBhvBodEtMwHgOWzPWZiogYI2KkrkYWrK9NDSKxhrQmxm1zEr5DPQR09e58QazdpyFo3fg83wmhlhCSpO5IUBTb1ISYdaVHEBEJGt4ZazW7pKvrI62aNwNiZGM98I1dxQhppUr77hK7vn0IsQbjIiYHzvKfw0+hPqwnRTMbyqwoHzW1nMQIS5ebGLSW0HnrTjZ/7tO09vVS3NnH9q8foLCtB58k6/UCoNYbYiPGLJ/uIiTTFaoj46gGXvjSoxw7/BRiLbOjZUKSgqy/SkVEl890EXxllp677mDLfZ8lmZmh9PBBNnzmdny1xk0PHaS5p5tQSz4QiGWZTkQItZT+R7/Ghv23MzN8mdKhewmJJ5mcZtcjh6iOTXDip8+Q62xHvb++AAAwENLAxMmzvPLQ91Ag1BIKW3vY98wT2Fy8+B0lo5c1EtnKAFQRa1DvmRg4i1iLr1QhBMSahUZUs1AYQb1HrF0TiLWxnQgun8u0Obfo5GINyZVpbnn8G+z9+eNouvZwrLnbaVAQRYMu6BPGWfxslfZbdrD1vruwTTnadpUoH30b19IMaKPHagiL9v1gfK9KOlWhOlqm7yt3Y/M5VJXuT+yps2dKMjFFcmWaZGp6yZCsvd+LNFQkSzKJHF0f202hr5e+r97Dud8+T3HHNjZ9/k4GfvYbmnu6adnag6YpwQfKR0+h6ULuWB2AKqiiSQoh+1QfUB9wLXn2/eqHtG3fzszldzn2o6e58YEvcPMj91O4cTO3/eQxNtz5cYIm1MYmOPKpB6mNlpHINbyxKgATRYhzxB3FrAqqVaJiC2IM6XSFlx78Li2bPsz0+WFmLl5i9LW3UJ+y5/vfpGP3Tbz+rSconziDcY50amZR9awIQIxh6txFOm7dwf4/PYmYLGXUe0wc4as1Rl5+g8mONsQZ4vZWxt96myvvXGDT3Z/k0j9e5/Qv/9gIocvnFrHmskmoqhjnOPbjp5kdGcfmYtR7QpoStbYw9sZJBp89QvPGD+EKzdg4Rqyl+l6ZsX+fILZFzvz6OTQE4o4iUaF5ScpePQcE4rZCI26qStzZRvnoKWYuXCLuKDZoWFQxseP8H/6GiSKG//oKUaE56xfLbV/s7e90oidFpPvqeYCgmKaYDfv34vJNGQAy4qkMj3D5xX8tZry5AaZaw7Xklzp1fR7QRI3Zs0ovEEK1xuCzRyAsrGGJbGbg6tpWxcQRtinOBpZVxGkIgl2hnYoQt7eyaPRRXZLZGmt+9T6gquJcU0tKMrMi1LWcZB2ixlhvxs/8c0LQQUEC9dvK/1kUEUV4N+8Lg1kZBn6fFbmub6q4NvtexIgqfx4aerViAKP59MkQklNiXIxqjcwTet1VNRGxkaof02B/AIgBGDt9ehJjD6j608ZFsYgYrv3isaKKiBjnIkVHJOgXx/977ALzitQAodjb3+mMPoZyQGALaMTqybyyCKDiMVzUIH9Rz+Hx4ePnmXc5nZPGlZn+/rh7ki3esMTQd+1ibEibkqkLQ0NDlatt/Q+vbYGkbSd3HwAAAABJRU5ErkJggolQTkcNChoKAAAADUlIRFIAAAAwAAAAMAgGAAAAVwL5hwAAB+xJREFUeJzVmn1snVUdxz+/c577fu+6tnuhhbVjzDE3h3OgRMRAAmQYCZLFCWowGiD+KyFR0agxUUlcDAlGJRohGAQCZiMxxmgwupllOouW4NbduYHb6rqXvoy1vS99nnN+/vHclo7elt6yO8o3ube595zn9Pc953x/L+dcqA+Bm4JZ2t4FbLeAqdcidb4zgAdYvnxDXtP6IRW5RqDNe99EI6cbYFAoqdFXJkLXOzZweLDWZAE3ve9bCVjAtbauaZFC6mFRPivGdIHUZdpMaO1dvQ4CL0bGff+NY8X/8hYS0+zabuEFt6xr/bWKecoYs1G9R1U96KWZ+hkQA2LEGFT9EF7vH+rve3HS1ukEDOCXd27Y7C27RWSJehciElB/m11KKKpOjAkQwXl/98iJvueprYTUDJTWNWsKEqb2GzHrVF0EsohEDIADEUVLYtyHh44dLhIv0U0W8GYi+VVj7TpVFy5C4wEseG+MzePNo9RkIoC0t1+d14wcFmNWoqrM4rIugAhi6nVT1DVVMh5QnN84dLJYDAA1WftBFblM1fl4Vd4GIviJEFeqgAjxZAioIoElyGdBtUn2qzcmCLzqLUAxAHBet9jAqCqet5v9mvH57k7W3rcNCWw846rYbIYze3o4vuslgmwGbVLcqO2dawHivS7ayjy9jRiDGy+z+p5PcPUDnycsnyfIZPHqUOe4/PYbGe7tY/zYACaVbOJKSOubBBA3V9eZzwqIMFE5T+XUIKNHT5Ao5Mh1d2DTKVLL2hg7egJJp2qSagocTG0XnbevF1MTrypBOk1lcITdn/4Krz7yC4JcFnUe9R4JbHPMnmYKzMfbXPCIEJWrhOfH0MgxKVwfRrXPcR9XqRKeH7/YBtfFvP29GENUqrDs+k2s+/JnyHV3Uh0aIb2inY8/s4Pk0gKuXEG9suWRBxl4aR/FnzyLSSaaqIMGCCCCr1bp3r6VrjtuozIyiEmnCPJZCqtXoThcZQKNHEs/sJa2zes5vaeHkd5DTfVIjUVcEXwYEVbGqZwdZvhfh0Ak3vMiqCrJpQXaNr+fIJcm2VJodlBrkADE/j6dYvz4Kfbd/+2pLSLGEI6XWPaRTdy868eAzGq8GBPL5yKQW3DOI9aQaMlfQEACQ5DLTutU5zkjhGMl1DkSS/LvWB+NeaHp0HgGZ7zm2OtiDNF4mc6tN7Dm3jtx5clUZOG4ZFmnGMFVJ8iu6uC6H32N9PJWqoMjnPzjXhL53IJFvvAVaBRiiEplrvriXSQKWaJyhVV33YJG/h2VTJeGgBFctUphbRdd224lqlTxYUTrNevIdCzDh9HCh76IZs4KMYZotMQVd9xMZmU7rlTBjZfJdXewdNP7cKUqYm2shwZF3XwCIvjqBLnuDlbffTtiDCd2vcS5g0dJZHKs+NgW1Mfi99UJqFskzY7miFhAvSfIZbjhie+R7VyOWEu2YwXVoXP0PfZrrvrCp+i87UZW3LiFREsOMYbrH/8O+e4OXGUCVEm0FDjyxE6OPLmT5JJCXaEvnIAIEth46afigEXsZIKrGGtpv24D+c4riKIyIsKBHU8yfnyA4d5DhGOjFNauIrNyGcs/upmuu27FVSrYdBp1ISnbxsnL9+JDN6u7bZiAeo1jQOSoDp7DpOJAZowhHCsRvjEW86slfy8/tINU+1IQoXJ2hDN7ekivbGfk1SKjR0/Qes3VdG/fSvt1G/FhxOvP/I7Te3oIshlMIuDcv/9DIjd7LtUYAVWCTApESK9sY9PDD4CNawMRwYchmc4VcWodWLxz9O/6M4l8Ns6XbFwvizFUz4ww+PdXWbphLVd+7pOYVILq0DB9jz3NaPF1bCaNdw6bTmHTqVnFPX8CqkgQMPpaP2PH+smtuoyNX79vqp5HiUk4RzQ6jkkm8JUqqdYWgnwmXrmpEwsFI5z9Wy9r7r0TBBKFPEee2Enp2Ekyl1+GuoiamGrP1se8Caj3JJbkObDjlwBsevgBKoPDmODCIdTF4i3+9DmGeg5g08kZfl69YjNphv5xgPKpsyQKOaLxEsde+AOSCNAomndkblgDEgSxoJxSHjhLeH48FnKNZK6rA6zhtad/GxsxeepyAQPFJhOUBwYZ6S2ydts2is89x8grRRJLcg1lqY17Ie8JMimSmRZa1l9ZO3+VKcPEWkSE5JICJTk96zCqigSGg48+RXhulEM/exaTCObcLu+cQK0WGOo5QN/Pf0VUKs84nVNiL1UdfqPmYucea/TIcfY/+AiJXHZBxzANEVDvsZk0p/6yn//9/q/IHKlwUMhiEnbuYxVVTDJBKp2Kt9sCaoMFVWRBJkWQy8w+u4B6N2f79PHUNXYsNR0LisTqFfzC/+nFhHnL3/cSzNSbICXmt+CLBgolqBFQ0Vc09tjviZUQQJVeqBmcivw/1bnzNbey2FfCePUYzG4AA9vtwMDhQUR/I2IFdHGosz6cGGvU68tD/Qd6iMufFxQQH5nvqrphMDMukxcJlDiAY9CHap9l8lbejAwcPI7Kl0REECzowivtiw51gDc2CFTdNwb7D+2u/fzAzbjobr1i/T1WzOMYaalFx+hduylWQMSKMYIqXt03h08Uf1DvonsSFnBtXRs2iPJD0K3G2ODdUnXsbTyq7EP0W0PH+/7E7D81mMJUh5iI3CTiN6vSNjklTbZba5aVRKXXK3uH+w/uj5venPm3g2FxxQQhntgZ+D+MhpYd5DFyNAAAAABJRU5ErkJggolQTkcNChoKAAAADUlIRFIAAABAAAAAQAgGAAAAqmlx3gAACyZJREFUeJzlm3uMX0d1xz9nZu7vuQ/vw89d27hJ/ErzklsU1NAVAmIIlaAQC6pSNZSGVhUgoVJRqWqbliDxTyWUNn0klP7RCEoI9IEINASUKI+GUkc4jnF2sVJ7Y8ev3f3t47f7e92Z0z/u3fV6vWuv98H+7H6lu3f33rmzc86cOXPOd2ZgcTDQ5+CAXWT5tYSlr88BZjGFZRHvDeAvPDpg27cPtC61dauJVj9cO3nyZGXWI0mvsNA3l1OAJRW8s+eWXmP8AUXfDuwGNqMKyJUU+POCppKUUY4ivGiD/da5U6++kr6fkWUuFhLAAr5r664tYB5U5F5jTNLrGhLZmxAiMz9Q9R7kh+rDn42ceu0lEkvW9LrwzTz1WMB39O7ab8T+kxizWYMHNE7KiyzwXTMgEVBVEXFiDBo0FuSPht448iXmUcJcQSzgu3t234+1jyR1hRjEzlP2GoB6EGOMkxDiR4ffOPp7zPFpsz2lBXzn1t3vxtpHVINX1QDiuCaFh7TjCKHRMNbd37V1z58DPpnR0hLp3QC6fvvejSHoTxDZgKqyyKnkGoACXsTYQLh7ZPDo06QdPi2gABq8flGM3Ugy6K8X4eHCdC4oD/f23pknmRrFpC9919Y7tiB6r4ag06ZzncGoBm/E7qzI+LsBhT5r2LfPAQi1D4txRQiepY55EcRaxNmL79O/myZwJaKq8LHkj2dxHDyoAIreJSwjuBFBY0+jPM68YYKCK+Qw2QxrGEiIBhVU38r2vhwnnq05wG/f3pebCGdvSRt29QpIhY/aitxw3/txxQIaAiICqolajXDqO88xcewEJp+FsCZKMKAqQncnQztG4KgDdFRH8lbZPC3O1dYqxtColLn9Lz7Jzt/9CI1qOTGk6Z4WsNkcW/bfxbP3fgaNYzBmrSxBRUyGRmMLcNSkEqgg8dKrVIy1FLdtojZRojpcIi5PEeIYX29QL00weeoMbbt/gc479hBPVRPrWEOIMTGAm/1suZWGRowYg8tlmTp5hvKJN7H5HB233ISNHITQNCGVqgqs5FwvSZqgIeBaigz+2w955gOf4r8/+QXiySpi0381k7A0B5atgGlTDo34wphWxViDyWYx2eiiXtc4oN4jpjnirOW1QgRfq4MIue51iLNprqWYXJZMRytRa/FCj6sStRVx+RxxZe39AKR90779tnXO148j0p524xVbJqnwrTdu45e/9Mdkuzuw2QhxDkQI1Rq+WgdriIr5GSXEU1U09hx64G849eRzRG1F1C9I2KwGgogx6uN3DJ/qf2bpFmAN8VSVnnt+le5fuhVXyCGRQ0Ni4iabIdPRRtRaRJXkuSqukKPQu5E9n/ltXEs+EX4NLcFduchlIIAqcTXpVZPN4FpyqSvQC7SDSBIW+ICvVGlMTJLtbCfT1kptZDSxmjXCCv1nxRZyjL76M1794pexuWyaTScQEeKpKh237+YXP/dxNPao92j4uZr+vFgx1Ysz1EsTnPnBS7iW4kXCiTE0xssJoWYMSrw4s5f0xypGjCtnewriLFF7C65QuEQBCLhCfvH1iUAIqAaMs+gq5Q4rOxmroj4kDm/ulT5fFEQIjQZiDa6Qx1fqqzZlNkc0MhsiqA+4YoG3feVB3vnk39O2ZwdxtbYqwVPTKUCsoTFR5sb7PsCmd7yV3OZubv/8p7DZzKo4zeZSgAihWqfYu4m3fOQe6iPjxOOTdNy2m/a9N+Ar1RW3gqZSgBhDPFVhx2++j+LWTfh6HQCbzdC172Z8vQErTKs1jwJE0Dgm293Btg/dTWNyCuMcYg2hEbP5nXfiCjlY4bB5zRUwTZqaTERjssKWu3+F4rbNCb84XsZXa4R6g7Zdb6GwZWNiBemMMC8Bm94Xi7VVgCr10hj1kVGqZ4YwznLjxz9IqNaJWoocf/w/Gf/ZIMZZMh3tdN95a+IHUm6hXhqjNjRKbWSU2nB6HxqlXhpbdPC0RkG4QFBsLsvuT3+UqLUFX6lQ3N5D6w1b0dhTOTdM/8NfRcxH2XDXHckweNfbOPH495KgSJWb7j9AtqudEPsZAhZj8NUax7/2JL5auyL3uGZZiIaAyWXY9Qe/QW5DFxrHhNhTHx2n0LOJgUefoHp2mPMvvMzOTxxANdBx2y7ymzcw8fob3PzZj3H7A5+mUZmcVakizlEvjTH4raeJpypXnDVWfgik1NiC1wJQVcRZCj0bGX75CK//83+Q7e5g7OjrTJ0+hwjkNnTRvnsHufWd3Pg7v07l/Hn8ZGVZUeLKWoAq2ojROL44aDEmfT69Kq2IMYRqnf6//RpRS5GQ0mTxZIXBJ56iPl7GFXJUh0oM/+gwLR9+D2It3XfeRm5jF/mejTRGJxgfOM6p7z6HzWUT0jUdAqFWX1TMsHwFqCbCpuaX6WzHFfKXJEPiHFFr4cJ4NIKv1njtocfAWGZv3Ihai9hMhPpkceXN77/ItgP7iStT9NzzdkKtTn10AlfIcfShxzjx9e8Stbcla7qaLMLMUHFXcIbLU4BqwvwUWpk8c4aOW3fyrqcend/UUwUlHKKZWUfMdLQhUZSsFEmih2n2CMDms5QO9VM9N0ymvZXc+s4krbaWsSPHGPqvQxS398x8O1OHn3dL0CVYug9QxUQR5f89ydkXfpwwQpmITEcbmXWtl14dbUStSZrs8llCrU5cqSaNnSZI0vtF7HIUUT03TOlQP7aQI9Qb+Fodm8lw7Cv/Sn10PCk6t45FYskKUB9wrUVOPPEUz//W59KwNcnhxRhEzJx7sn4o1lIvjXP4C49QHx1PmeTLmKkIoRFz+gcvJXWg2FyO8uCbvPnUCwnnuIwkaflDIBPhioWkrVaol6ZolKdSBzTdk4ARMuvayK1v58g//CMnvvE98j0b0cblV+Q0BGw2Q+lQP/FkBQ2BqJhn4JvfpzZUItPRflU9Phcr5gTVJ+M2nqxQO1+6pGfFGqKWYsoFKjafXVy0pknZ8YHjnH3+IDve/z5KA6/x+mPfxhXzy06RV2YaFEkWPAp5Wm/aRvveGxLhZJZnSpUT5VqwucxVrQWoJjPJT/7kISb6T3D66RepnS81iQLSLO7c8y8TtRQI8WXMMShRewvl46cwkVs82ZkOtXppnFc+/3e4Qg5XzK0IQbJsH5AEL1V+9Pt/CfPvDZn7CSZyCXN8NaltGilm13ckZOkKkaQrNATAFRfP+Krq0qhu1VnR5MpgxULhZljkWArWnBBZa8xWQJPuAV8diIjCtAI0iCZbR//fQENwkG4fzVR8Q4TxZtm/s8oQVD1WxiBRgDl//qdl4NWUWLg2vdnioCCi6CgF+gEM+/alw0D+Z2bB//pFECOqyJHh/v5JwBoO/poHCNiva/BxuoH6OkWyFVjgq0CAvhnmwgChc+uuZ4xxfRqC5/pzigqiaBir+bCzfHpgGObEAUYyf6iqnnkOF1370FiMMcCflk8PDJEeEplWQADs0ODhg6rhs8Y4B9rgulGC1sW4SIP/5vDJ1x5OD4B6WODQVNfWPY8Y6+4PPp4+O3Ct+gUFjY1xkVf/Y4/bPzZ4eIxZFj5XsACY4TeOfkKDf0BErIgxyekr9en7ZrcKnWmviIhxUdDweBzkPWODh0sXyiSYL/SZOW7a0btrvzH2r0TMzdPH8dJZslljBUFEZPrwZAjnVHhwZPCnf52+N8xp+2Vivz4Hz8bs3ZvpmtD3KnKfoPuAHjHGNJ0dyEyaPaTwihH5F1tz/3727CvnWODUaPrZZXHRmdve3t58xa7bDrqJeOnHC1YFzkGIy5r1AyPHjo3PerPgueHFQlKveS3FBelx/ytnN/8Hz0cscppnFLEAAAAASUVORK5CYIKJUE5HDQoaCgAAAA1JSERSAAAAgAAAAIAIBgAAAMM+YcsAABRwSURBVHic7Z17kGRVfcc/v3Pu7e6Z2ZmdmR32Abs8ll32EaLAxAV5OBoFeS0SZVDQMiZFkQhqoinzhxYlVYqJVaawIqQikkrKaEy5llFgI0opzLK8HcBCl+WhUVnYZXZ3Znfe3ffe88sf93bP+7k92z0791N1C+g+032553t+53d+v3N+DSlLGjnBvudEQyt9A/NBksvS2upDm1fpG1rUjDzD4nMtK+X8QAEMEI1/46STti6LlhdMGb/rhEZ6rGrTcul+9eneie+2edARUSbrUA4BCLRZ6AiLLzRv2NZAvvcCI97b1YU+In+FkinDdy0R1IkYo7gnVM0TiIaFMPpGTegNHzy4pz9pNOWAmwvHKgBbvIHmDRsayHsXiJi/E2Wboo3Geqgqqm6RzmYVQgBVRAwiggLORf0Cw6p6V7a27u79L3ceGtUa5vmEj0UAAmjD2q3NVvRvjHILIi1iBHUuuSUNEATEHsP3LGUcqi55hh4iiBhwrleFJ5yL7uzZ99JP4qbtFnbM2RrMQwDtFnYo4Fas27RdxP47mBWKA1UFdSDF+T71/stHMsI1AvEkecTOufsDp3/R98bew9DqQ2cwlw+dYweVVGab1275H2PMdmITHyBS9FRTFp7SQBMxAnRHUfTRntf37iT2C5RZTgmz77DWVp/OzqD55C3vMZ78vYi51EWhQ2RBlicps0VDEeupcyHCHYfXv/glOgiJheBm+uvZdVzS+U2nbLzSGv9+RIy6KExGfUrlUUCN9U0UBju79734PkaswLSWYOa1eXu7TTr/Kmv8+xQl7fyqQwDjwiBvrb2qee2WH9GGoa3NMsMgn94CtLV5dHSETevOutiK94iqFtunQZ1qRTUw1vejKLi/e9/ea4p9OFXz6Toy7uw2PFHzZRAbL+jTzq9qRHwXhYExdnvjuk3b6egIaW+fchk+nQWwQNS8dvN9xnrbNQojJF3PLxIUiAQhInxXz2sv76a93bJjYpxgqtFsgWjFuk3XGGO3axSFaecvKgRVEPFEzZdXrXpLXen1cUwmAAGihrVbm1XNdzWORKVmf7Eh4qmLAuv5lxS8/GfZsSOitXWC4z6xY+NG1mr0KWttDeqiSdulVD8inosiZ4x8ctX69Svp7AwZZwXGd6zQ2RmydasVMbc65yRd7i1qBHWRMV5zkM/cCDDeCowVQHu7AbSxLzjfiGlANSKN8i12jKqi6BWAsn79mOjgaAEIwNq1a2sM9ksImTSHewIgYtU5Z613WdMpW65MVgIlh36sBdixI9rX0BChsk1jLzKd+08INBQRFdG3AbB166QCMABNvdG7xEiSbaoSROZ+pYwgYpMo7vkbNmzIsmdPyRkcEUBrqyF+9Z1GTE01zP9iDYigQYiGc7kixNpUCCMYVUXgPT3WZhiVJRzv4YuqTBk3Pp6IEYKj/ZhclmxzAxq6Wcox3pE0fOAQXn1tLARNfZkYGcyrywJ9pVdG/VNXbNpUz4D5LSItyVOrzBAyQjSUp+X8t7D5EzfSePZG3HAezEwuiYIYNAj53fd+zG/+44eEg8OpCCBJEnleFIaf73597z8UU/xjLIBGkYDkpJKWPzH5uZZGLvjXL5BtaSLs7cPmsrP8AAWnnPO5T6EKv/7KvWRbmtDwmDbPniiIornRL0wYUoJU1PkTawj6Bjit/XKyLY3kD3ajypzmf40iBg4e4IwbrqTu1JNx+ULqDySIyJRxgOpBQXwPMQYpmv25rACMQcOQulPXcOp1lxL0DcQOZcoEqjfMO82cPZk5F2/yZKXx/TSeNQ3VK4CpECHb0jjWpKtSONo/uWiWuvM3A4tHAKpgDC5fYM+d38LlC4gxqHOYbIb1H74ak82Ac+l8PwcWjwAAMQZXCHjxzm8RHO3D+B4uCPGX13N6+3uxNbmRU0kps2JRCQAoTQEm440IoGFZOurnyeITALETqGGEipT+PWV+VNfaaLbJnLkmf9IE0ZRUhwUQKc3voHFAx02/DNQwRIVS8GfKti75vCBMvkfQKPUTilReACJoFBEc6SO3ugWT8XCFEJvLTL6EE/Dr6wAd8QHq6ybPWqhicxn8hnoyTQ0MH+zBDefxG+qmFdhSorICSDrfq82x6ZYPcfr1VyC+B85hMj6Fo/0jAZ5i25oa2n7wtbHBHQGvpgaNopKpF89SONrP+g9fzWkfuAxbk+XIr15h713/xeGnX8DmMqkIqLAAxBqCI32c9fEPcc7nPsXgoQNgksPG6ibvoJIFGD3kdXKznlgAW5uDMGLVO7fRePZGHnr3XxL09iOet+QDRZVzAkVw+QK51S2c8cErGDh0AI2ikfl9Nj7AqATQlG2dxhtKgPzBbrIrGjnjI9sJ+4dG8gxLmIo/ATFSSvws6CoAML5HODjMGR+8gtzqFlwhzRJW3gmEKc2wungamE8XKYm4xo9y1URwS7vji1SHACZDFa+2Bq82F08Hc+kvjTs/HBwmGhqeOMqX+Lw/mqoUgDqHV1tD1+5n6XrsWbzamjnF+MUYwsEhVl50HisvPo9wMJ3vp6IqBYBTbG2Orsee5Zd33E2uqRkNZh/uFd8y3NPNWz9/K2suu5Cwf7AKvJ3qpDoFAKUpoKaxmcwc9/SJZxEFr7YmNfczUL0CIJ4KXDHxM8eEjwujNDU8C1LDuMRJBXAsnABZxlQA80SMiSOXQXKQapEKIRXAPIiXmcN4tTVkmpejkUPDcFEGl6raCaxGxLMUuo9y8uWX0PqVz2CyGQ4+8TxPf/IOXBAuugRTagHmgFhD0DvAyktaueCe2/GX1yNGWPe+P+W8f/xM3Ciuq1DZG50DqQDmQjKwN916AybjEw0OgSr5w0doedvZnPmxa5OoYyqAE47imcVV72hl1SWtBEf64s0rxoBz1JyyijM/9mf4dbVoGC4aK5AKYLaoIiJsvOm6iZ1rDOHAENkVjbRceA7R0OJJM6cCmAXx6B9k5TtaWdX2JwR9gxMPm0YRmaZ6Gv9oQ1KTYHE82sVxl5Vm/OifxMsXGy8NG8/eSKaxPp4GFgGpAGZArCU42j/96Id4i9twgZPe/lZyq1eUtqFXO6kAZkBdhMll2Xjz9VOOfiAWQCEg09TAmksvpNC7OGoSVP8dVpJiuZqVzTSfsyme20ct8WT8CBdBg4hVl7SSbWyIM5hVbgVSAUyDWEPQP8Rp111GZpIOjYbzY3YvixGi4QLN527B5DJJne3qJhXAVCTb1uvWreaMD19NOJQvjX6NIvyGOt748W6GDxzCZkdOMamLMNkMzeduJhouVH1QKBXAFHWGxIuXfqffcCV161bHZeqKo98YouECXY8/F2cEi35Bclo529TAyotb421s000BVVABdckLYOIhkxCNIqL+IerWreKMG68a4/lr5PCX1XLoqRf4zbd/RNfuZ/GW1ZZOJok1FHoHOPmyi8g0N6BBMLHjkv+eTwXUcrO0s4EipYOmY172LIXDRzj9xqupW7ea/KEjY84oosor39yByfh0Pf486z96TVyMMnlfg5CaNS2seNvZHPjZU/Fh1Cj5DiOlDa6Zpoa5bVtTCIeGylr0amkKQOKR7NXkaPvBnfjLlk2M36ticpkxB1Q1cvgNdbz5yDMceOQZcitWcOipXzK0/xC51S2l0a5RhFe/nJUXnssbDz428rkSH01XdZx/922c9PZz4oTSTFvWVRHPI+jrp+P9f0vQV75zjUt7CkgsgN+wbOK1vD4pMadj2qPKK/d+Pz7BnPUodPfyxk8fI9NQN2YaCI72c/IVl1Az6giaCLh8gW1f/zxrr3kXYg1+Y8Pk3z/ZNdUx+GNgaQuAKXyA5Brd+RpGeHU1vLnrF3Tt6sSvr42rkvuWrt2d5Ht6Y0tR/BsFrzaHV5sDBVPMJ1x8Hqdc+Q7yXT2gWnEfYMkLYFqKS7swQjyLV5fj5W/sIPkxDdTFx8+7n9ublK0b8QNcoUDN6hbWXH5xXMMwKV+/8abrkk0jLKh3P1uWvADEs4jnTX2JkGlqABF+efu/0N35a7xlNSPm3ljccIHu514cW3RCBBeErLzoXDJNDRQOH4n3EozPJyQiE3+aeyhd5f/pxqXpBBZRJegbAJXJN3E4h8llObzrF+z9+nc48LMnya1cMeK5qyKeZbirmzcf7WTNZReOdKgRwsE8Ldv+mNzKZgb/cICz/vqDo/IJkhxiNShQ6Omd+vxiyQkcKHvZ2+oXwHzM5EztdWSHT8f7P82UT1VBPEO++yhuuEDNmpNwwdg0r0aOTEMd+x96nK2f/nPE98FFyXIwINPSyOq2bfx+x4M0n7d1bD5BFZPL8dQtX6Sr4xnsstq40uk09x0ODZX19w+qWgClCl9zdoBmrjQWNytagOkfuvF9bDYzofOLnyG+x9D+Qxx65gXWvPsCgt4BxCYidI7m1q34y+vw62sp9PQh1pSWlPsfeoLXH3gEW5vDHelj+iEuZc8wVq8AihW+ltfjNyyb8+HQaSuNjWuLzrwOLwVyJvsMawn7jtL12HOccvnFI9NAshxce1UbrlAYW7ZeFZP1Ofjk83Gls2xmdv+PZd5yXpUCGF3h6/T2987PS1adWGlsinbH+lA1cvjLl7H/wd1svvUGvNpaNApLU5ErFOLiV8WvSYJMA7/fz+s7d8WRwjCqyHmCqhCAjjoBLH5yS8UKXzW56f942g+evNLYgpwaFggHh+MTQ3W1496TMZZdI0emqZaX7v4u/b97g2xLY8XK3VZ+GZgUf86e1DThdwDG+gDzuCbzAVTx6mpij7tcA04Vk8kwdOAQb/z4Ufzly6auRqqKyWUZeO0Av/vu/8YBpQpWLq2cBUiCKcX6/8aPq3+v/8j2sXX/yxgk0TDC1uR4s+MZCkf7xkbujvnD48qlXY8/x5kfu3YkOTS+mVP8miwv3fUAA68dqOjoh0oXiizW///af6JBENf9v/7yhan77xyZFY0Uuo/S+dmvolEUJ1TK9D3qFK82y+Gnf8XQgcPkVq2YmApO4gaFI738/vs/xR8VUKoUVT0FlCg6anO5RuMUk83w5q5neOLm2wkHh7HZbNk6v3iP4vkUjvSy7/6HJzXtsUhydD//EsNd3bG/U+GDpFXnBE6GyWXnWiUu/qk4KI26oG+Qpz7+RfIHu0tHustOkmYOevuTusXj30+yifd8Dzecx+aycbsKUhUCmA5Vpf//9iWjdTYyiH9bqGbNSSO7diUO9ZqMHztoC1QkWiOHX1/LvgceYdMtN5QKXxf3ART3EnTt6kwcxcpvGq1uASS7a7oefRZXKMzsuUu8xDOZDKe+/z1IZlQ+Pxl9GjnEW6CZb1RUsOeFl1l5SStBKU0c38Mr936/lE0se2B/HlS3AJJgzsabPjCHBxZ3dNA/WJH5VYzBBQF7//k7tFzwVmxtDa5QILuyidd++DO6dj9b8aXfaKpbAACqFGaMkY+n/DHz2RJHBevp2t3JkzffXqoisu++h3n6k3dgsplK+31jqDoBjHEI5x0D0BGHMkm9Hs+1toYRmcYGDvz8KR669KY4JN3Ti4iJhVlFP1RRXQJIloT+8vryFVlIcukm4x3XnTdxveMc4eAQ9A/GfoBIVXU+VIsAxkUFbTZT1kCQGEOUL4z8ivhxssHqXBwRtJQl6bQQVIcAYMyvgi7IgxIhs3zZ8a8aXoWdPpqqEQBQmgIWivQHJidSXQIg7aTjTeVzASkVJRXAEicVwBInFcASJxXAEicVwBInFcASJxXAEmcyAVRHojploRjTv2MEoM4JUHdcbyflOKNj+rcoAAVMjzHDqvrzZC9daglOHBQR45zLI/JzADo7HYy2AK2tlldfzSs8LHHKNBXACYVYVS10r6x7OHlhnACKzYx6VMNuxZSyI5Bv6ukZc3BxRACdnSFAoUa/EUXhAGJ8UiGcGKiGxhgUd2/Pb3/bS2trqW8nWIAazxsWJH/cbzJlwVGVI4wb1KMFoLS1eQf37BlQ9OtGJEJ1cfzsRcp0KGI8F0UHgzr3b0DJ2sN4C9DREQEaLOMu51yEmNQfWOwk5t/hvt3/8suHRpt/mDgFKO3tts+YPlV9Ml0NnAiIUVURkQcBWL9+6kBQiT17Ck7kNgEpe23SlOOHaijWWhe5ju7X9v6U9nbLjh1j9txNFEDcwB7Z9+KuyEX3iTEG1XSj3uJDQVRV+50Jb2OKkTxVMkgBk1119AZVlxSmSyODiwrV0Hq+ry766pHXXnmU1lZv/OiH6e27BVzjqZuvsmr+G9UMgjfD36RUA6qRGGucczv9wP/Qm5ub8kUHf3zT6TuztdWnszNoXrv5C56XuT0KgzxCdqHuO6UsOBADOpgJj5y0f//+QWJLP6kFn34/QGdnSGur7weZr4ZhsNNYm0U1WICbTikPDgSByDm9fv/+/cO0t087fc/GnBcP5tvmtVt+ZK29ykVhhEj5S1enHAMaCcYCUeTc+3pe37uTeBqf1oGfzY4gTdpp95kvXhtF0f1iEqcwXR1UB6qBiLWIdEcuuKbn9b07k4DPjP0zF4dOksu1nLr5atT8EBGrLgoQSZ3DiqARiBjrmygMdobIR3v37elmFiO/yFz2BCrg4Avm0B/2PuBCdwXoQ8b6PnFdljC+oZQFRpMcjRPjWRRVF97efeaL18ad3z7rzod5j9o2DzpCwK5Yt+U24BNi7ApU48ixapiU6CoKLLUO8yf53RoNY//OeHFszqHwE1X3T92v7X2IZJpmjrmbY+mYktKWnXVWS2bI3izwDhHzXhFBi2KIZ40QTZNKc0bEL0bjRQwgaBQeMsbeEzrd1bPv1z8BSsv1eX3Fsd4itNnEGgDQdNqWK6zaberC80XMRaqKWNuQmoA5IoKLIlDtRSigfFNF+oLI3dP3xt7DxVbJNe8obbn6ZYIQAJo3bGsIBnt935qbUTJpNHnWOGM84zR8gmz4JED3q6/2lt5ta/Po6FDmMNcfT2yyBEkpK21e8lzLakwX2jLHn9/aWnWVSBYF8dbtotlMfaiU8vP/WIZGouKSBdkAAAAASUVORK5CYIKJUE5HDQoaCgAAAA1JSERSAAABAAAAAQAIBgAAAFxyqGYAAAZkSURBVHic7d05chtXFIbRlss7YMwFMOYyHHOVjrkMx1qAYq2BCmSWLQhDD2/s/5xYVWxSvN+7DYDAsgAAAAAAAAAAZ/Gl9wWU8vT88tH7Gsjy/dvX6ednym/AsDOq2aIwxcUaeGY1ehCGvjiDz1mMGoLhLsrQc3YjxWCYCzH4pBkhBN0vwOCTrmcI/uj1hZfF8MOy9J2DLuUx+HBd622g+QZg+OG21vPRNACGHx5rOSdN1g2DD/vUviWovgEYftiv9vxUDYDhh+NqzlG1ABh+KKfWPFUJgOGH8mrMVfEAGH6op/R8FQ2A4Yf6Ss5Z15cCA30VC4DTH9opNW9FAmD4ob0Sc3c4AIYf+jk6fx4DgGCHAuD0h/6OzOHuABh+GMfeeXQLAMF2BcDpD+PZM5c2AAi2OQBOfxjX1vm0AUAwAYBgmwJg/YfxbZlTGwAEWx0Apz/MY+282gAgmABAMAGAYKsC4P4f5rNmbm0AEEwAIJgAQDABgGAPP3rYA4CP/fXP382+1vvrW7OvxTnc+4hxATig5eBfEgLWuhcAtwA79Rz+Eb4+5yAAEEwAdhjl9B3lOpiXAEAwAZicLYAjBACCCQAEEwAIJgAQTAAgmABAsD97X0CKta/d97QeLdkAIJgAQDABgGACAMEEAIIJAAQTAAgmABBMACCYAEAwAYBgAgDBfDDIDWf4oxwfHsKy+GSgTc4w+JeEIJtPBlrpjMO/LOf9vjhOACCYAPzr7Kfk2b8/9hEACCYAQWwBXBIACCYAEEwAIJgAQDABgGACAMF8MtABvV9j72k9jrIBQDABgGACAMEEAIIJAAQTAAgmABBMACCYAEAwAYBgAgDBBACCCQAEEwAI5s+B6eLanzL3/vPqRDYAmrv1Pgbe36A9AaCpR0MuAm0JAM2sHW4RaEcAGM7765sINCIANLFloA1/OwLAsISgPgGgOoM8LgGAYAJAVUdPf9tDXQIAwQSAapze4xMACCYAVFHy9LdJ1CMAEEwAKM6JPQ8BYAqiUocAUJRBnYsAQDABYBq2i/IEgGIM6HwEAIIJAEXsOf29C3B/AsBU3GaUJQAcZijnJQB0Yf0fgwBwyNHTf08IbBzlCADNOf3HIQDs5iSenwDQ1LXT321APz4dOFziILX8nke/3bEB0MwIw5AYvHsEgCG0uA0w/L8TAJroffob/usEAIIJANWtPf1rbQlO/9sEgKkZ7mMEgKrc+49NACCYAFDF++vbrtO/5NOBTv/HBIDieq/9rOelwBQz0uA7/dcRgHAjDe2n99e3Xa/yO/q9jPizqM0tACyZw78sAsAJWf/XEwCG1PI9AlJP/2URAE7G6b+NAEAwzwIc4LSpa8+zAXu+RjIbAAQTAGKln/7LIgAQTQAYWq1T2un/kwBAMAEgjtP/P18e/YOn55ePFhcyqjM91TfzL37J/4eZfw57fP/29eac2wBCpP3S3+Ln8CsBgGACEOAMp94ZvocReSnwiRmaX/l5/M4GcFJ+2VlDAIggiNcJANMwxOUJAKcnHLd5ELCQVr9kZ3phEv0JQCEGs42tbxLi9L/PLQAEEwCms/ZUd/o/JgBM6dFwG/51BIBp3Rpyw7+eBwGZmmE/xgYAwQQAggkABBMACOY9AeHkvCcgcJUAQDABgGACAMEEAIIJAAQTAAgmABBMACCYAEAwAYBgAgDBBACCCQAEEwAIJgAQTAAgmABAMAGAYAIAwQQAggkABBMACCYAEEwAIJgAQDABgGAPA3Dvc8WAsT2aXxsABBMACCYAEEwAINiqAHggEOazZm5tABBMACCYAECw1QHwOADMY+282gAg2KYA2AJgfFvm1AYAwQQAgm0OgNsAGNfW+bQBQLBdAbAFwHj2zKUNAILtDoAtAMaxdx4PbQAiAP0dmUO3ABDscABsAdDP0fkrsgGIALRXYu6K3QKIALRTat48BgDBigbAFgD1lZyz4huACEA9peeryi2ACEB5Neaq2mMAIgDl1Jqnqg8CigAcV3OOqj8LIAKwX+35aTqcT88vHy2/Hsyq1cHZ9HUAtgF4rOWcNH8hkAjAba3no+swuiWAn3odjF1fCmwbgL5zMMwA2gZIM8IB2P0CLgkBZzfC4H8a5kKuEQPOYqSh/78hL+qSEDCrUQf/09AXd4sgMKrRB/7SVBd7jyjQ2mzDDgAAAAAAAET4AZpKwFnLzB/rAAAAAElFTkSuQmCC
'@))
    $manifestText = [IO.File]::ReadAllText($manifest).Replace("`r`n","`n").TrimEnd("`r","`n").Replace("`n","`r`n") + "`r`n"
    [IO.File]::WriteAllText($manifest,$manifestText,[Text.UTF8Encoding]::new($true))
    if ((Get-FileHash -LiteralPath $manifest -Algorithm SHA256).Hash -ne 'B593F7FF99E22093A74C9524B77117E3942EAF3BFFD2C9C3EC27B2F0D7CA6FE2') { throw 'Manifiesto distinto al revisado.' }
    if ((Get-FileHash -LiteralPath $icon -Algorithm SHA256).Hash -ne 'D04965D0D5CAC885761D5AB4C9C00B774D64CD3225288087C105F8F66EA1F193') { throw 'Icono distinto al revisado.' }
    & $csc /nologo /noconfig /nostdlib+ /target:winexe /optimize+ /debug- "/win32manifest:$manifest" "/win32icon:$icon" "/out:$exe" @refs $source
    if ($LASTEXITCODE -ne 0 -or -not (Test-Path -LiteralPath $exe -PathType Leaf)) { throw 'Compilacion fallida.' }
    $files = @(Get-ChildItem -LiteralPath $out -Force)
    if ($files.Count -ne 1 -or $files[0].Name -ne 'PortChime.exe' -or $files[0].PSIsContainer) { throw 'Contenido inesperado.' }
    $escaped = [System.Security.SecurityElement]::Escape($out)
    $config = Join-Path $root 'PortChime-SafeLab.wsb'
@"
<Configuration>
    <VGpu>Disable</VGpu>
    <Networking>Disable</Networking>
    <AudioInput>Disable</AudioInput>
    <VideoInput>Disable</VideoInput>
    <ProtectedClient>Enable</ProtectedClient>
    <PrinterRedirection>Disable</PrinterRedirection>
    <ClipboardRedirection>Disable</ClipboardRedirection>
    <MemoryInMB>4096</MemoryInMB>
    <MappedFolders><MappedFolder>
        <HostFolder>$escaped</HostFolder>
        <SandboxFolder>C:\PortChimeTest</SandboxFolder>
        <ReadOnly>true</ReadOnly>
    </MappedFolder></MappedFolders>
</Configuration>
"@ | Set-Content -LiteralPath $config -Encoding UTF8
    Write-Host 'COMPILACION: PASS | PORTCHIME v1.0.1 (RC2) | CHEBINARIO' -ForegroundColor Green
    Write-Host ('SHA256 FUENTE: ' + (Get-FileHash -LiteralPath $source -Algorithm SHA256).Hash)
    Write-Host ('SHA256 EXE: ' + (Get-FileHash -LiteralPath $exe -Algorithm SHA256).Hash)
    Write-Host 'VERSIONES ANTERIORES CONSERVADAS | SIN PUBLICAR | SIN EJECUTAR EXE EN HOST'
    try {
        Start-MpScan -ScanType CustomScan -ScanPath $exe -ErrorAction Stop
        Write-Host 'DEFENDER: SOLICITUD DE ANALISIS OK'
    } catch { throw 'Analisis no confirmado; revisa Seguridad de Windows.' }
    Write-Host 'Revisa Seguridad de Windows antes de ejecutar dentro de Sandbox.'
    Write-Host ('CARPETA DE PRUEBAS: %LOCALAPPDATA%\CheBinario-Lab\' + (Split-Path -Leaf $root))
    Write-Host 'Abrir PortChime-SafeLab.wsb despues de confirmar Defender. No se inicia automaticamente.'
}

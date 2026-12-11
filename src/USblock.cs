// USblock - versao nativa (.NET Framework 4.8, C# 5).
// Servico do Windows (SYSTEM) que bloqueia armazenamento USB + bandeja (usuario).
//
// Modos (um unico USblock.exe):
//   USblock.exe             -> bandeja (ou instalacao, se ainda nao instalado)
//   USblock.exe --service   -> executado pelo Gerenciador de Servicos (SYSTEM)
//   USblock.exe --install   -> instalador (eleva, cria senha, registra servico)
//   USblock.exe --uninstall -> desinstalador (eleva, pede senha, remove tudo)
//
// Bloqueio: USBSTOR/UASPStor Start=4 + politica RemovableStorageDevices Deny_Read/Write.
// Teclado, mouse e fones USB NAO sao afetados (classes de driver diferentes).

using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Reflection;
using System.Security.Cryptography;
using System.Security.Principal;
using System.ServiceProcess;
using System.Text;
using System.Threading;
using System.Drawing;
using System.Windows.Forms;
using Microsoft.Win32;

namespace USblockApp
{
    static class P // caminhos e constantes
    {
        public const string APP = "USblock";
        public const string SERVICE = "USblock";
        public static readonly string DATA =
            Path.Combine(Environment.GetEnvironmentVariable("ProgramData") ?? @"C:\ProgramData", APP);
        public static readonly string CONFIG = Path.Combine(DATA, "config.txt");
        public static readonly string STATUS = Path.Combine(DATA, "status.txt");
        public static readonly string REQ = Path.Combine(DATA, "requests");
        public static readonly string INSTALL_DIR =
            Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), APP);
        public static readonly string INSTALL_EXE = Path.Combine(INSTALL_DIR, "USblock.exe");
        public static readonly string[] SVCS = new string[] { "USBSTOR", "UASPStor" };
        public const string GUID_REMOV = "{53f5630d-b6bf-11d0-94f2-00a0c91efb8b}";
        public const int LOOP_MS = 3000;
    }

    static class Util
    {
        public static string SelfPath()
        {
            try { return Process.GetCurrentProcess().MainModule.FileName; }
            catch { return Assembly.GetExecutingAssembly().Location; }
        }

        public static bool IsAdmin()
        {
            try
            {
                var id = WindowsIdentity.GetCurrent();
                var pr = new WindowsPrincipal(id);
                return pr.IsInRole(WindowsBuiltInRole.Administrator);
            }
            catch { return false; }
        }

        public static bool Elevate(string args)
        {
            try
            {
                var psi = new ProcessStartInfo(SelfPath(), args);
                psi.UseShellExecute = true;
                psi.Verb = "runas";
                Process.Start(psi);
                return true;
            }
            catch { return false; }
        }

        public static int Run(string exe, string args)
        {
            try
            {
                var psi = new ProcessStartInfo(exe, args);
                psi.UseShellExecute = false;
                psi.CreateNoWindow = true;
                psi.WindowStyle = ProcessWindowStyle.Hidden;
                var p = Process.Start(psi);
                p.WaitForExit();
                return p.ExitCode;
            }
            catch { return -1; }
        }

        public static void Msg(string text)
        {
            try { Ui.Info(text, P.APP); }
            catch
            {
                try { MessageBox.Show(text, P.APP); } catch { }
            }
        }

        // --- hex / senha ---
        public static string ToHex(byte[] b)
        {
            var sb = new StringBuilder(b.Length * 2);
            for (int i = 0; i < b.Length; i++) sb.Append(b[i].ToString("x2"));
            return sb.ToString();
        }

        public static byte[] FromHex(string hex)
        {
            var b = new byte[hex.Length / 2];
            for (int i = 0; i < b.Length; i++) b[i] = Convert.ToByte(hex.Substring(i * 2, 2), 16);
            return b;
        }

        public static string Hash(string pw, byte[] salt)
        {
            using (var d = new Rfc2898DeriveBytes(pw, salt, 200000))
                return ToHex(d.GetBytes(32));
        }

        public static void SetCred(Dictionary<string, string> cfg, string pw)
        {
            var salt = new byte[16];
            using (var r = new RNGCryptoServiceProvider()) r.GetBytes(salt);
            cfg["salt"] = ToHex(salt);
            cfg["hash"] = Hash(pw, salt);
        }

        public static bool CheckPw(Dictionary<string, string> cfg, string pw)
        {
            try { return Hash(pw, FromHex(Get(cfg, "salt", ""))) == Get(cfg, "hash", ""); }
            catch { return false; }
        }

        // --- dicionario key=value ---
        public static string Get(Dictionary<string, string> d, string k, string def)
        {
            string v; return d.TryGetValue(k, out v) ? v : def;
        }

        public static Dictionary<string, string> LoadKV(string path)
        {
            var d = new Dictionary<string, string>();
            try
            {
                foreach (var line in File.ReadAllLines(path))
                {
                    int i = line.IndexOf('=');
                    if (i < 0) continue;
                    d[line.Substring(0, i)] = line.Substring(i + 1);
                }
            }
            catch { }
            return d;
        }

        public static void SaveKV(string path, Dictionary<string, string> d)
        {
            var sb = new StringBuilder();
            foreach (var kv in d) sb.Append(kv.Key).Append('=').Append(kv.Value).Append("\r\n");
            // WriteAllText faz truncate NO MESMO arquivo: preserva a ACL ja aplicada.
            File.WriteAllText(path, sb.ToString());
        }
    }

    static class Block // o bloqueio no Registro
    {
        static int ReadStart(string svc)
        {
            try
            {
                using (var k = Registry.LocalMachine.OpenSubKey(
                    @"SYSTEM\CurrentControlSet\Services\" + svc))
                {
                    if (k == null) return -1;
                    object v = k.GetValue("Start");
                    if (v == null) return -1;
                    return Convert.ToInt32(v);
                }
            }
            catch { return -1; }
        }

        static void WriteStart(string svc, int val)
        {
            try
            {
                using (var k = Registry.LocalMachine.OpenSubKey(
                    @"SYSTEM\CurrentControlSet\Services\" + svc, true))
                {
                    if (k != null) k.SetValue("Start", val, RegistryValueKind.DWord);
                }
            }
            catch { }
        }

        static void Policy(bool deny)
        {
            string bas = @"SOFTWARE\Policies\Microsoft\Windows\RemovableStorageDevices";
            string sub = bas + "\\" + P.GUID_REMOV;
            try
            {
                if (deny)
                {
                    using (var k = Registry.LocalMachine.CreateSubKey(sub))
                    {
                        k.SetValue("Deny_Read", 1, RegistryValueKind.DWord);
                        k.SetValue("Deny_Write", 1, RegistryValueKind.DWord);
                    }
                }
                else
                {
                    try { Registry.LocalMachine.DeleteSubKey(sub, false); } catch { }
                    try { Registry.LocalMachine.DeleteSubKey(bas, false); } catch { }
                }
            }
            catch { }
        }

        public static void Apply(Dictionary<string, string> cfg)
        {
            foreach (var s in P.SVCS)
            {
                int cur = ReadStart(s);
                if (cur != -1 && !cfg.ContainsKey("orig_" + s)) cfg["orig_" + s] = cur.ToString();
            }
            foreach (var s in P.SVCS) if (ReadStart(s) != -1) WriteStart(s, 4);
            Policy(true);
        }

        public static void Remove(Dictionary<string, string> cfg)
        {
            foreach (var s in P.SVCS)
            {
                if (ReadStart(s) != -1)
                {
                    int orig = 3;
                    string o;
                    if (cfg.TryGetValue("orig_" + s, out o)) int.TryParse(o, out orig);
                    WriteStart(s, orig);
                }
            }
            Policy(false);
        }

        public static bool Active()
        {
            foreach (var s in P.SVCS) if (ReadStart(s) == 4) return true;
            return false;
        }
    }

    static class Ipc
    {
        // (bandeja) envia pedido; retorna id
        public static string Send(string acao, string senha, string nova)
        {
            string id = Guid.NewGuid().ToString("N");
            var sb = new StringBuilder();
            sb.Append("id=").Append(id).Append("\r\n");
            sb.Append("acao=").Append(acao).Append("\r\n");
            if (senha != null) sb.Append("senha=").Append(senha).Append("\r\n");
            if (nova != null) sb.Append("nova=").Append(nova).Append("\r\n");
            try { File.WriteAllText(Path.Combine(P.REQ, id + ".req"), sb.ToString()); return id; }
            catch { return null; }
        }

        // (bandeja) espera o ack; 1=ok, 0=falha, -1=timeout
        public static int WaitAck(string id, int timeoutMs)
        {
            int waited = 0;
            while (waited < timeoutMs)
            {
                var st = Util.LoadKV(P.STATUS);
                string lid;
                if (st.TryGetValue("last_id", out lid) && lid == id)
                    return Util.Get(st, "last_ok", "0") == "1" ? 1 : 0;
                Thread.Sleep(300);
                waited += 300;
            }
            return -1;
        }

        // (servico) processa os pedidos pendentes
        public static void Process(Dictionary<string, string> cfg)
        {
            string[] files;
            try { files = Directory.GetFiles(P.REQ); }
            catch { return; }
            foreach (var f in files)
            {
                var ped = Util.LoadKV(f);
                string acao = Util.Get(ped, "acao", "");
                string id = Util.Get(ped, "id", "");
                if (acao == "")
                {
                    // possivelmente escrita parcial; descarta se for antigo
                    try { if ((DateTime.UtcNow - File.GetCreationTimeUtc(f)).TotalSeconds > 20) File.Delete(f); }
                    catch { }
                    continue;
                }
                bool ok = false;
                if (acao == "enable")
                {
                    cfg["state"] = "on"; Block.Apply(cfg); Util.SaveKV(P.CONFIG, cfg); ok = true;
                }
                else if (acao == "disable")
                {
                    if (Util.CheckPw(cfg, Util.Get(ped, "senha", "")))
                    { cfg["state"] = "off"; Block.Remove(cfg); Util.SaveKV(P.CONFIG, cfg); ok = true; }
                }
                else if (acao == "changepw")
                {
                    if (Util.CheckPw(cfg, Util.Get(ped, "senha", "")))
                    { Util.SetCred(cfg, Util.Get(ped, "nova", "")); Util.SaveKV(P.CONFIG, cfg); ok = true; }
                }
                Status.Write(cfg, id, ok);
                try { File.Delete(f); } catch { }
            }
        }
    }

    static class Status
    {
        public static void Write(Dictionary<string, string> cfg) { Write(cfg, null, false); }

        public static void Write(Dictionary<string, string> cfg, string lastId, bool ok)
        {
            var st = new Dictionary<string, string>();
            st["state"] = Util.Get(cfg, "state", "off");
            st["ts"] = DateTimeOffset.UtcNow.ToUnixTimeSeconds().ToString();
            if (lastId != null)
            {
                st["last_id"] = lastId;
                st["last_ok"] = ok ? "1" : "0";
            }
            else
            {
                var old = Util.LoadKV(P.STATUS);
                string lid;
                if (old.TryGetValue("last_id", out lid))
                {
                    st["last_id"] = lid;
                    st["last_ok"] = Util.Get(old, "last_ok", "0");
                }
            }
            Util.SaveKV(P.STATUS, st);
        }
    }

    // ===================== SERVICO (SYSTEM) =====================
    class UsblockService : ServiceBase
    {
        volatile bool running;
        Thread worker;

        public UsblockService() { this.ServiceName = P.SERVICE; }

        protected override void OnStart(string[] args)
        {
            running = true;
            worker = new Thread(Loop);
            worker.IsBackground = true;
            worker.Start();
        }

        protected override void OnStop() { running = false; }

        void Loop()
        {
            try
            {
                var cfg = Util.LoadKV(P.CONFIG);
                if (Util.Get(cfg, "state", "off") == "on") { Block.Apply(cfg); Util.SaveKV(P.CONFIG, cfg); }
                Status.Write(cfg);
            }
            catch { }
            while (running)
            {
                try
                {
                    var cfg = Util.LoadKV(P.CONFIG);
                    if (Util.Get(cfg, "state", "off") == "on" && !Block.Active())
                    { Block.Apply(cfg); Util.SaveKV(P.CONFIG, cfg); }
                    Ipc.Process(cfg);
                    Status.Write(cfg);
                }
                catch { }
                Thread.Sleep(P.LOOP_MS);
            }
        }
    }

    // ===================== INSTALAR / DESINSTALAR =====================
    static class Svc
    {
        public static bool Exists()
        {
            try
            {
                foreach (var s in ServiceController.GetServices())
                    if (string.Equals(s.ServiceName, P.SERVICE, StringComparison.OrdinalIgnoreCase))
                        return true;
            }
            catch { }
            return false;
        }

        public static void Create()
        {
            string bin = "\"\\\"" + P.INSTALL_EXE + "\\\" --service\"";
            Util.Run("sc.exe", "create " + P.SERVICE + " binPath= " + bin +
                     " start= auto obj= LocalSystem DisplayName= \"USblock - Controle de USB\"");
            Util.Run("sc.exe", "description " + P.SERVICE +
                     " \"Bloqueia dispositivos de armazenamento USB (pen drives, HDs/SSDs externos).\"");
            Util.Run("sc.exe", "failure " + P.SERVICE +
                     " reset= 0 actions= restart/5000/restart/5000/restart/5000");
        }

        public static void Start() { Util.Run("sc.exe", "start " + P.SERVICE); }
        public static void Stop() { Util.Run("sc.exe", "stop " + P.SERVICE); }
        public static void Delete() { Util.Run("sc.exe", "delete " + P.SERVICE); }
    }

    static class Acl
    {
        public static void Apply()
        {
            // Pasta base: SYSTEM/Admin total; Usuarios apenas leem (status.txt)
            Util.Run("icacls", "\"" + P.DATA + "\" /inheritance:r" +
                " /grant:r *S-1-5-18:(OI)(CI)F" +
                " /grant:r *S-1-5-32-544:(OI)(CI)F" +
                " /grant:r *S-1-5-32-545:(OI)(CI)RX");
            // config.txt: remove Usuarios (hash da senha nao pode ser lido)
            Util.Run("icacls", "\"" + P.CONFIG + "\" /inheritance:r" +
                " /grant:r *S-1-5-18:F /grant:r *S-1-5-32-544:F");
            // requests: Usuarios SO ESCREVEM (W)
            Util.Run("icacls", "\"" + P.REQ + "\" /inheritance:r" +
                " /grant:r *S-1-5-18:(OI)(CI)F" +
                " /grant:r *S-1-5-32-544:(OI)(CI)F" +
                " /grant:r *S-1-5-32-545:(OI)(CI)(W)");
        }
    }

    static class AutoStartTray
    {
        const string RUN = @"SOFTWARE\Microsoft\Windows\CurrentVersion\Run";
        public static void Set()
        {
            try
            {
                using (var k = Registry.LocalMachine.OpenSubKey(RUN, true))
                    if (k != null) k.SetValue(P.APP, "\"" + P.INSTALL_EXE + "\"");
            }
            catch { }
        }
        public static void Remove()
        {
            try
            {
                using (var k = Registry.LocalMachine.OpenSubKey(RUN, true))
                    if (k != null) k.DeleteValue(P.APP, false);
            }
            catch { }
        }
    }

    static class Installer
    {
        public static void Install()
        {
            if (!Util.IsAdmin()) { Util.Elevate("--install"); return; }

            string pw = PwdDialog.AskNew("USblock - criar senha",
                "Crie uma senha para controlar a protecao:");
            if (pw == null) return;

            try
            {
                Directory.CreateDirectory(P.DATA);
                Directory.CreateDirectory(P.REQ);
                Directory.CreateDirectory(P.INSTALL_DIR);

                string self = Util.SelfPath();
                if (!string.Equals(Path.GetFullPath(self), Path.GetFullPath(P.INSTALL_EXE),
                                   StringComparison.OrdinalIgnoreCase))
                    File.Copy(self, P.INSTALL_EXE, true);
            }
            catch (Exception e) { Util.Msg("Falha ao preparar os arquivos:\n" + e.Message); return; }

            var cfg = new Dictionary<string, string>();
            cfg["state"] = "on";
            Util.SetCred(cfg, pw);
            Block.Apply(cfg);                 // grava originais e aplica o bloqueio
            Util.SaveKV(P.CONFIG, cfg);
            Status.Write(cfg);

            Acl.Apply();                      // trava as permissoes (depois de criar o config)
            Svc.Create();
            Svc.Start();
            AutoStartTray.Set();

            // abre a bandeja ja como usuario normal (explorer = sem elevacao)
            try { Process.Start("explorer.exe", "\"" + P.INSTALL_EXE + "\""); } catch { }

            Util.Msg("USblock instalado e ATIVO.\r\n\r\n" +
                "- Pen drives e discos externos: BLOQUEADOS.\r\n" +
                "- Teclado, mouse e fones USB: normais.\r\n" +
                "- Protecao roda como SERVICO (services.msc) e inicia no boot.\r\n" +
                "- O icone aparece na bandeja (ou no proximo login).");
        }

        public static void Uninstall()
        {
            if (!Util.IsAdmin()) { Util.Elevate("--uninstall"); return; }

            var cfg = Util.LoadKV(P.CONFIG);
            string pw = PwdDialog.Ask("USblock - desinstalar", "Digite a senha para desinstalar:");
            if (pw == null) return;
            if (!Util.CheckPw(cfg, pw)) { Util.Msg("Senha incorreta. Cancelado."); return; }

            Svc.Stop();
            Thread.Sleep(1200);
            Svc.Delete();
            Block.Remove(cfg);
            AutoStartTray.Remove();

            try { Directory.Delete(P.DATA, true); } catch { }

            // apaga a pasta de instalacao depois (o exe esta em uso)
            try
            {
                string bat = Path.Combine(Path.GetTempPath(), "usblock_rm.bat");
                File.WriteAllText(bat,
                    "@echo off\r\nping 127.0.0.1 -n 3 >nul\r\n" +
                    "rmdir /s /q \"" + P.INSTALL_DIR + "\"\r\ndel \"%~f0\"\r\n");
                var psi = new ProcessStartInfo("cmd.exe", "/c \"" + bat + "\"");
                psi.CreateNoWindow = true; psi.UseShellExecute = false;
                psi.WindowStyle = ProcessWindowStyle.Hidden;
                Process.Start(psi);
            }
            catch { }

            Util.Msg("USblock desinstalado. O Registro foi restaurado.");
        }
    }

    // ===================== IDENTIDADE VISUAL =====================
    static class Ui
    {
        public static readonly Color BLUE = Color.FromArgb(0, 58, 191);    // #003ABF (logo)
        public static readonly Color BLUE_HOVER = Color.FromArgb(0, 46, 153);
        public static readonly Color BLUE_SOFT = Color.FromArgb(225, 231, 255);
        public static readonly Color INK = Color.FromArgb(22, 28, 51);

        public static Image LogoImage()
        {
            try
            {
                var asm = Assembly.GetExecutingAssembly();
                using (var s = asm.GetManifestResourceStream("USblock.logo.png"))
                    if (s != null) using (var tmp = Image.FromStream(s)) return new Bitmap(tmp);
            }
            catch { }
            return null;
        }

        // janela base: moldura azul de 1px + cabecalho azul com a logo + corpo branco
        static Form Shell(string title, int cw, int ch)
        {
            var f = new Form();
            f.FormBorderStyle = FormBorderStyle.None;
            f.StartPosition = FormStartPosition.CenterScreen;
            f.ClientSize = new Size(cw + 2, ch + 2);
            f.BackColor = BLUE;                 // aparece como moldura de 1px
            f.Padding = new Padding(1);
            f.ShowInTaskbar = false;
            f.TopMost = true;

            var content = new Panel();
            content.Dock = DockStyle.Fill;
            content.BackColor = Color.White;
            f.Controls.Add(content);

            var header = new Panel();
            header.Dock = DockStyle.Top;
            header.Height = 56;
            header.BackColor = BLUE;
            var pb = new PictureBox();
            pb.Image = LogoImage();
            pb.SizeMode = PictureBoxSizeMode.Zoom;
            pb.BackColor = BLUE;
            pb.SetBounds(14, 10, 36, 36);
            var tl = new Label();
            tl.Text = title; tl.ForeColor = Color.White; tl.BackColor = BLUE;
            tl.Font = new Font("Segoe UI", 12F, FontStyle.Bold);
            tl.AutoSize = true; tl.Location = new Point(58, 16);
            header.Controls.Add(pb);
            header.Controls.Add(tl);
            content.Controls.Add(header);

            f.Tag = content;
            return f;
        }

        static Button Primary(string text, DialogResult dr)
        {
            var b = new Button();
            b.Text = text; b.DialogResult = dr;
            b.FlatStyle = FlatStyle.Flat; b.BackColor = BLUE; b.ForeColor = Color.White;
            b.FlatAppearance.BorderSize = 0;
            b.FlatAppearance.MouseOverBackColor = BLUE_HOVER;
            b.Font = new Font("Segoe UI", 9.5F, FontStyle.Bold);
            b.Cursor = Cursors.Hand;
            return b;
        }

        static Button Secondary(string text, DialogResult dr)
        {
            var b = new Button();
            b.Text = text; b.DialogResult = dr;
            b.FlatStyle = FlatStyle.Flat; b.BackColor = Color.White; b.ForeColor = BLUE;
            b.FlatAppearance.BorderColor = BLUE; b.FlatAppearance.BorderSize = 1;
            b.FlatAppearance.MouseOverBackColor = BLUE_SOFT;
            b.Font = new Font("Segoe UI", 9.5F);
            b.Cursor = Cursors.Hand;
            return b;
        }

        public static void Info(string text) { Info(text, P.APP); }

        public static void Info(string text, string title)
        {
            int cw = 418;
            var font = new Font("Segoe UI", 9.75F);
            int textW = cw - 40;
            int textH = TextRenderer.MeasureText(text, font,
                new Size(textW, 2000), TextFormatFlags.WordBreak).Height;
            int ch = 56 + 18 + textH + 18 + 34 + 16;
            var f = Shell(title, cw, ch);
            var content = (Panel)f.Tag;

            var lbl = new Label();
            lbl.Text = text; lbl.Font = font; lbl.ForeColor = INK; lbl.AutoSize = false;
            lbl.SetBounds(20, 56 + 18, textW, textH + 4);
            content.Controls.Add(lbl);

            var ok = Primary("OK", DialogResult.OK);
            ok.SetBounds(cw - 20 - 96, ch - 16 - 34, 96, 34);
            content.Controls.Add(ok);
            f.AcceptButton = ok; f.CancelButton = ok;
            f.ShowDialog();
            f.Dispose();
        }

        public static string AskPassword(string title, string prompt)
        {
            int cw = 398;
            int ch = 56 + 16 + 22 + 6 + 28 + 20 + 34 + 16;
            var f = Shell(title, cw, ch);
            var content = (Panel)f.Tag;

            var lbl = new Label();
            lbl.Text = prompt; lbl.ForeColor = INK; lbl.AutoSize = false;
            lbl.Font = new Font("Segoe UI", 9.75F);
            lbl.SetBounds(20, 56 + 16, cw - 40, 22);
            content.Controls.Add(lbl);

            var tb = new TextBox();
            tb.UseSystemPasswordChar = true;
            tb.Font = new Font("Segoe UI", 10.5F);
            tb.SetBounds(20, 56 + 16 + 22 + 6, cw - 40, 28);
            content.Controls.Add(tb);

            var ok = Primary("OK", DialogResult.OK);
            ok.SetBounds(cw - 20 - 90, ch - 16 - 34, 90, 34);
            var cancel = Secondary("Cancelar", DialogResult.Cancel);
            cancel.SetBounds(ok.Left - 10 - 100, ch - 16 - 34, 100, 34);
            content.Controls.Add(ok);
            content.Controls.Add(cancel);

            f.AcceptButton = ok; f.CancelButton = cancel;
            f.Shown += delegate { tb.Focus(); };
            DialogResult r = f.ShowDialog();
            string val = tb.Text;
            f.Dispose();
            return r == DialogResult.OK ? val : null;
        }
    }

    // cores do menu da bandeja (realce em azul claro)
    class BrandColors : ProfessionalColorTable
    {
        public override Color MenuItemSelected { get { return Ui.BLUE_SOFT; } }
        public override Color MenuItemSelectedGradientBegin { get { return Ui.BLUE_SOFT; } }
        public override Color MenuItemSelectedGradientEnd { get { return Ui.BLUE_SOFT; } }
        public override Color MenuItemBorder { get { return Ui.BLUE; } }
        public override Color MenuBorder { get { return Ui.BLUE; } }
        public override Color ToolStripDropDownBackground { get { return Color.White; } }
        public override Color ImageMarginGradientBegin { get { return Color.White; } }
        public override Color ImageMarginGradientMiddle { get { return Color.White; } }
        public override Color ImageMarginGradientEnd { get { return Color.White; } }
        public override Color SeparatorDark { get { return Ui.BLUE_SOFT; } }
    }

    // ===================== DIALOGO DE SENHA =====================
    static class PwdDialog
    {
        public static string Ask(string title, string prompt)
        {
            return Ui.AskPassword(title, prompt);
        }

        // pede senha + confirmacao; repete se nao conferir; null = cancelou
        public static string AskNew(string title, string prompt)
        {
            while (true)
            {
                string p1 = Ask(title, prompt);
                if (p1 == null) return null;
                if (p1 == "") { Util.Msg("A senha nao pode ser vazia."); continue; }
                string p2 = Ask(title, "Confirme a senha:");
                if (p2 == null) return null;
                if (p1 == p2) return p1;
                Util.Msg("As senhas nao conferem. Tente novamente.");
            }
        }
    }

    // ===================== BANDEJA (usuario) =====================
    class TrayApp : ApplicationContext
    {
        NotifyIcon ni;
        System.Windows.Forms.Timer timer;
        ToolStripMenuItem miStatus;

        public TrayApp()
        {
            ni = new NotifyIcon();
            ni.Icon = LoadIcon();
            ni.Visible = true;
            ni.Text = P.APP;

            var menu = new ContextMenuStrip();
            menu.Renderer = new ToolStripProfessionalRenderer(new BrandColors());
            menu.Font = new Font("Segoe UI", 9.5F);
            menu.ForeColor = Ui.INK;
            miStatus = new ToolStripMenuItem("Status: ...");
            miStatus.Enabled = false;
            miStatus.Font = new Font("Segoe UI", 9.5F, FontStyle.Bold);
            menu.Items.Add(miStatus);
            menu.Items.Add(new ToolStripSeparator());
            Add(menu, "Ativar protecao", OnAtivar);
            Add(menu, "Desativar protecao (senha)", OnDesativar);
            menu.Items.Add(new ToolStripSeparator());
            Add(menu, "Trocar senha", OnTrocar);
            Add(menu, "Desinstalar (admin+senha)", OnDesinstalar);
            Add(menu, "Fechar icone", OnSair);
            ni.ContextMenuStrip = menu;

            timer = new System.Windows.Forms.Timer();
            timer.Interval = 4000;
            timer.Tick += delegate { Refresh(); };
            timer.Start();
            Refresh();
        }

        void Add(ContextMenuStrip m, string text, EventHandler h)
        {
            var it = new ToolStripMenuItem(text);
            it.Click += h;
            m.Items.Add(it);
        }

        Icon LoadIcon()
        {
            try
            {
                var asm = Assembly.GetExecutingAssembly();
                using (var s = asm.GetManifestResourceStream("USblock.logo.ico"))
                    if (s != null) return new Icon(s);
            }
            catch { }
            return SystemIcons.Shield;
        }

        bool IsOn()
        {
            return Util.Get(Util.LoadKV(P.STATUS), "state", "off") == "on";
        }

        void Refresh()
        {
            bool on = IsOn();
            miStatus.Text = on ? "Status: BLOQUEADO" : "Status: liberado";
            ni.Text = P.APP + (on ? " - bloqueado" : " - liberado");
        }

        void OnAtivar(object s, EventArgs e)
        {
            if (IsOn()) return;
            string id = Ipc.Send("enable", null, null);
            int r = id != null ? Ipc.WaitAck(id, 8000) : -1;
            Util.Msg(r == 1 ? "Protecao ATIVADA." : "O servico nao respondeu.");
            Refresh();
        }

        void OnDesativar(object s, EventArgs e)
        {
            if (!IsOn()) return;
            string pw = PwdDialog.Ask("Desativar protecao", "Digite a senha:");
            if (pw == null) return;
            string id = Ipc.Send("disable", pw, null);
            int r = id != null ? Ipc.WaitAck(id, 8000) : -1;
            Util.Msg(r == 1 ? "Protecao DESATIVADA." : (r == 0 ? "Senha incorreta." : "O servico nao respondeu."));
            Refresh();
        }

        void OnTrocar(object s, EventArgs e)
        {
            string atual = PwdDialog.Ask("Trocar senha", "Senha atual:");
            if (atual == null) return;
            string nova = PwdDialog.AskNew("Trocar senha", "Nova senha:");
            if (nova == null) return;
            string id = Ipc.Send("changepw", atual, nova);
            int r = id != null ? Ipc.WaitAck(id, 8000) : -1;
            Util.Msg(r == 1 ? "Senha alterada." : (r == 0 ? "Senha atual incorreta." : "O servico nao respondeu."));
        }

        void OnDesinstalar(object s, EventArgs e)
        {
            Util.Msg("Sera aberta a desinstalacao (pedira Administrador e a senha).");
            Util.Elevate("--uninstall");
        }

        void OnSair(object s, EventArgs e)
        {
            Util.Msg("Fechando apenas o icone.\r\nA PROTECAO CONTINUA ativa (servico).");
            ni.Visible = false;
            try { ni.Dispose(); } catch { }
            ExitThread();
        }
    }

    // ===================== ENTRADA =====================
    static class Program
    {
        [STAThread]
        static void Main(string[] argv)
        {
            var args = new List<string>();
            foreach (var a in argv) args.Add(a.ToLowerInvariant());

            if (args.Contains("--service"))
            {
                ServiceBase.Run(new ServiceBase[] { new UsblockService() });
                return;
            }
            if (args.Contains("--install")) { RunUi(); Installer.Install(); return; }
            if (args.Contains("--uninstall")) { RunUi(); Installer.Uninstall(); return; }

            // sem argumentos
            if (File.Exists(P.CONFIG) && Svc.Exists())
            {
                RunUi();
                Application.Run(new TrayApp());
            }
            else
            {
                RunUi();
                Installer.Install();
            }
        }

        static bool _ui;
        static void RunUi()
        {
            if (_ui) return;
            _ui = true;
            Application.EnableVisualStyles();
            Application.SetCompatibleTextRenderingDefault(false);
        }
    }
}

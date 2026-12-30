using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.IO.Compression;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using Microsoft.Win32.SafeHandles;

public static class MftFast {
    const uint FSVOL = 0x00090064, DASD = 0x00090083;
    const ulong ROOT = 5;
    const ulong SEQMASK = 0x0000FFFFFFFFFFFF;
    const int CHUNK = 16 * 1024 * 1024;

    [DllImport("kernel32.dll", CharSet=CharSet.Unicode, SetLastError=true)] static extern SafeFileHandle CreateFileW(string n, uint a, uint s, IntPtr p, uint c, uint f, IntPtr t);
    [DllImport("kernel32.dll", SetLastError=true)] static extern bool DeviceIoControl(SafeFileHandle h, uint c, byte[] i, uint ie, byte[] o, uint oe, out uint r, IntPtr x);
    [DllImport("kernel32.dll", SetLastError=true)] static extern bool SetFilePointerEx(SafeFileHandle h, long d, out long p, uint m);
    [DllImport("kernel32.dll", SetLastError=true)] static extern bool ReadFile(SafeFileHandle h, byte[] b, uint n, out uint r, IntPtr x);
    [DllImport("kernel32.dll", SetLastError=true)] static extern bool CloseHandle(IntPtr h);
    [DllImport("advapi32.dll", SetLastError=true)] static extern bool OpenProcessToken(IntPtr p, uint a, out IntPtr t);
    [DllImport("advapi32.dll", SetLastError=true, CharSet=CharSet.Unicode)] static extern bool LookupPrivilegeValue(string s, string n, ref LUID l);
    [DllImport("advapi32.dll", SetLastError=true)] static extern bool AdjustTokenPrivileges(IntPtr t, bool d, ref TP n, uint z, IntPtr a, IntPtr b);

    [StructLayout(LayoutKind.Sequential)] struct LUID { public uint Low; public int High; }
    [StructLayout(LayoutKind.Sequential)] struct TP { public int Count; public LUID Luid; public uint Attr; }

    static void EnablePriv(string n) {
        IntPtr t;
        if (OpenProcessToken(System.Diagnostics.Process.GetCurrentProcess().Handle, 0x28, out t)) {
            LUID l = new LUID();
            if (LookupPrivilegeValue(null, n, ref l)) { TP tp = new TP { Count = 1, Luid = l, Attr = 2 }; AdjustTokenPrivileges(t, false, ref tp, 0, IntPtr.Zero, IntPtr.Zero); }
            CloseHandle(t);
        }
    }

    public static string Ping() { return "PONG"; }

    public class Rec {
        public bool IsDir;
        public ushort Seq;
        public ulong Parent, Base;
        public ushort ParentSeq;
        public string Name, Ads;
        public long Logical, Allocated;
        public long SiC, SiM, SiA, FnC, FnM, FnA;
        public uint Attrs, Reparse;
        public bool ResData;
    }

    static long Ep(long t) { return t == 0 ? 0 : t / 10000000L - 11644473600L; }

    static List<long[]> Runlist(byte[] b, int o, int a, int cap) {
        var runs = new List<long[]>(4);
        long lcn = 0;
        int i = a + BitConverter.ToUInt16(b, o + a + 0x20);
        while (i < cap) {
            byte h = b[o + i];
            if (h == 0) break;
            int lb = h & 0xF, ob = (h >> 4) & 0xF;
            i++;
            if (i + lb + ob > cap) break;
            long len = 0;
            for (int x = 0; x < lb; x++) len |= ((long)b[o + i + x]) << (8 * x);
            i += lb;
            if (ob == 0) { runs.Add(new long[] { -1L, len }); continue; }
            long off = 0;
            for (int x = 0; x < ob; x++) off |= ((long)b[o + i + x]) << (8 * x);
            if ((b[o + i + ob - 1] & 0x80) != 0) for (int x = ob; x < 8; x++) off |= ((long)0xFF) << (8 * x);
            i += ob;
            lcn += off;
            runs.Add(new long[] { lcn, len });
        }
        return runs;
    }

    static void ParseRecord(byte[] b, int o, int bpr, long bpc, ulong frn, Dictionary<ulong, Rec> all, Dictionary<ulong, string> dn, Dictionary<ulong, ulong> dp) {
        if (b[o] != 0x46 || b[o + 1] != 0x49 || b[o + 2] != 0x4C || b[o + 3] != 0x45) return;
        ushort fuOff = BitConverter.ToUInt16(b, o + 4);
        ushort fuCnt = BitConverter.ToUInt16(b, o + 6);
        if (fuOff >= 0x20 && fuCnt > 1 && fuCnt <= 16 && fuOff + fuCnt * 2 <= bpr) {
            for (int s = 0; s < fuCnt - 1; s++) {
                int tail = (s + 1) * 512 - 2;
                ushort orig = BitConverter.ToUInt16(b, o + fuOff + 2 + s * 2);
                b[o + tail] = (byte)(orig & 0xFF);
                b[o + tail + 1] = (byte)(orig >> 8);
            }
        }
        ushort flags = BitConverter.ToUInt16(b, o + 22);
        if ((flags & 0x0001) == 0) return;
        bool isDir = (flags & 0x0002) != 0;
        Rec r = new Rec();
        r.IsDir = isDir;
        r.Seq = BitConverter.ToUInt16(b, o + 0x10);
        r.Base = BitConverter.ToUInt64(b, o + 0x20) & SEQMASK;
        string bestName = null; int bestScore = int.MinValue;
        ulong parent = 0; ushort parentSeq = 0;
        long fnLogical = 0, fnAllocated = 0, dataLogical = -1, dataAllocated = -1;
        int ap = BitConverter.ToUInt16(b, o + 20);
        for (int g = 0; g < 48; g++) {
            if (ap + 8 > bpr) break;
            uint type = BitConverter.ToUInt32(b, o + ap);
            if (type == 0xFFFFFFFF || type == 0) break;
            uint len = BitConverter.ToUInt32(b, o + ap + 4);
            if (len < 8 || ap + len > bpr) break;
            byte nr = b[o + ap + 8];
            if (type == 0x10 && nr == 0) {
                int vlen = BitConverter.ToInt32(b, o + ap + 0x10);
                if (vlen >= 0x24) {
                    int vo = ap + BitConverter.ToUInt16(b, o + ap + 0x14);
                    if (vo + 0x24 <= bpr) {
                        r.SiC = Ep(BitConverter.ToInt64(b, o + vo));
                        r.SiM = Ep(BitConverter.ToInt64(b, o + vo + 8));
                        r.SiA = Ep(BitConverter.ToInt64(b, o + vo + 0x18));
                        r.Attrs = BitConverter.ToUInt32(b, o + vo + 0x20);
                    }
                }
            } else if (type == 0x30 && nr == 0) {
                int vo = ap + BitConverter.ToUInt16(b, o + ap + 0x14);
                int nmLen = b[o + vo + 0x40];
                int ns = b[o + vo + 0x41];
                int score = (ns == 1) ? 100 + nmLen : (ns == 3) ? 50 + nmLen : (ns == 2) ? nmLen : (ns == 0) ? nmLen - 50 : nmLen - 100;
                if (vo + 0x42 + nmLen * 2 <= bpr && nmLen > 0) {
                    string nm = Encoding.Unicode.GetString(b, o + vo + 0x42, nmLen * 2);
                    if (score > bestScore) {
                        bestScore = score; bestName = nm;
                        ulong pref = BitConverter.ToUInt64(b, o + vo);
                        parent = pref & SEQMASK; parentSeq = (ushort)(pref >> 48);
                        r.FnC = Ep(BitConverter.ToInt64(b, o + vo + 8));
                        r.FnM = Ep(BitConverter.ToInt64(b, o + vo + 0x10));
                        r.FnA = Ep(BitConverter.ToInt64(b, o + vo + 0x20));
                        fnLogical = BitConverter.ToInt64(b, o + vo + 0x30);
                        fnAllocated = BitConverter.ToInt64(b, o + vo + 0x28);
                    }
                }
            } else if (type == 0x80) {
                int nameLen = b[o + ap + 9];
                if (nameLen == 0) {
                    if (nr == 0) {
                        long vl = BitConverter.ToUInt32(b, o + ap + 0x10);
                        if (vl > dataLogical) { dataLogical = vl; dataAllocated = vl; }
                        r.ResData = true;
                    } else {
                        long re = BitConverter.ToInt64(b, o + ap + 0x30);
                        long al = 0;
                        foreach (var x in Runlist(b, o, ap, bpr)) if (x[0] >= 0) al += x[1];
                        al *= bpc;
                        if (re > dataLogical) dataLogical = re;
                        if (al > dataAllocated) dataAllocated = al;
                    }
                } else if (r.Ads == null) {
                    int no = BitConverter.ToUInt16(b, o + ap + 0x0A);
                    if (no + nameLen * 2 <= bpr) r.Ads = Encoding.Unicode.GetString(b, o + ap + no, nameLen * 2);
                }
            } else if (type == 0xC0 && nr == 0 && r.Reparse == 0) {
                int vo = ap + BitConverter.ToUInt16(b, o + ap + 0x14);
                if (vo + 4 <= bpr) r.Reparse = BitConverter.ToUInt32(b, o + vo);
            }
            ap += (int)len;
        }
        if (bestName == null) return;
        r.Name = bestName;
        r.Parent = parent; r.ParentSeq = parentSeq;
        r.Logical = dataLogical >= 0 ? dataLogical : fnLogical;
        r.Allocated = dataAllocated >= 0 ? dataAllocated : fnAllocated;
        all[frn] = r;
        if (isDir) { dn[frn] = bestName; dp[frn] = parent; }
    }

    static string ResolvePathFrom(string name, ulong startParent, Dictionary<ulong, string> dn, Dictionary<ulong, ulong> dp, out bool full) {
        var parts = new List<string>(8);
        parts.Add(name);
        ulong cur = startParent; int d = 0;
        full = false;
        while (d < 40) {
            if (cur == ROOT) { full = true; break; }
            string nm; if (!dn.TryGetValue(cur, out nm)) break;
            parts.Add(nm);
            ulong p2; if (!dp.TryGetValue(cur, out p2)) break;
            cur = p2; d++;
        }
        parts.Reverse();
        return String.Join(@"\", parts);
    }

    static string ResolvePath(ulong frn, Dictionary<ulong, string> dn, Dictionary<ulong, ulong> dp) {
        var parts = new List<string>();
        ulong cur = frn; int d = 0;
        while (d < 40) {
            if (cur == ROOT) break;
            string nm; if (!dn.TryGetValue(cur, out nm)) break;
            parts.Add(nm);
            ulong p2; if (!dp.TryGetValue(cur, out p2)) break;
            cur = p2; d++;
        }
        parts.Reverse();
        return String.Join(@"\", parts);
    }

    static string[] NoiseDirs = { "\\winsxs\\", "\\windows\\installer\\", "\\package cache\\", "\\windows\\servicing\\", "\\driverstore\\", "\\catroot\\", "\\softwaredistribution\\", "\\$recycle.bin\\" };

    static string Summarize(Dictionary<ulong, Rec> all, Dictionary<ulong, string> dn, Dictionary<ulong, ulong> dp) {
        var dirExe = new Dictionary<ulong, int>();
        int exeCount = 0;
        foreach (var kv in all) {
            Rec f = kv.Value;
            if (f.IsDir) continue;
            if (f.Name.EndsWith(".exe", StringComparison.OrdinalIgnoreCase)) {
                exeCount++;
                int c; dirExe.TryGetValue(f.Parent, out c); dirExe[f.Parent] = c + 1;
            }
        }
        var list = new List<KeyValuePair<ulong, int>>(dirExe);
        list.Sort((x, y) => y.Value.CompareTo(x.Value));
        var sb = new StringBuilder();
        int dirs = 0;
        foreach (var kv in all) if (kv.Value.IsDir) dirs++;
        sb.AppendLine("RECORDS=" + all.Count);
        sb.AppendLine("FILES=" + (all.Count - dirs));
        sb.AppendLine("DIRS=" + dirs);
        sb.AppendLine("EXES=" + exeCount);
        sb.AppendLine("EXEDIRS=" + dirExe.Count);
        sb.AppendLine("---SWDIRS---");
        int shown = 0;
        foreach (var kv in list) {
            if (shown >= 35) break;
            string p = ResolvePath(kv.Key, dn, dp);
            if (p == null || p.Length == 0) continue;
            string pl = ("\\" + p + "\\").ToLowerInvariant();
            bool skip = false;
            foreach (string n in NoiseDirs) if (pl.IndexOf(n) >= 0) { skip = true; break; }
            if (skip) continue;
            shown++;
            sb.AppendLine(p + "|" + kv.Value);
        }
        return sb.ToString();
    }

    static void JAppend(StringBuilder sb, string s) {
        sb.Append('"');
        for (int i = 0; i < s.Length; i++) {
            char c = s[i];
            if (c == '\\') sb.Append("\\\\");
            else if (c == '"') sb.Append("\\\"");
            else if (c < 0x20) sb.Append(' ');
            else sb.Append(c);
        }
        sb.Append('"');
    }

    static string ParseVolume(string drive, Dictionary<ulong, Rec> all, Dictionary<ulong, string> dn, Dictionary<ulong, ulong> dp) {
        drive = drive.Trim().TrimEnd('\\'); if (!drive.EndsWith(":")) drive = drive + ":";
        EnablePriv("SeBackupPrivilege");
        var vol = CreateFileW(@"\\.\" + drive, 0x80000000, 3, IntPtr.Zero, 3, 0, IntPtr.Zero);
        if (vol.IsInvalid) return "ERR_OPEN=" + Marshal.GetLastWin32Error() + " (run elevated: raw volume read needs admin)";
        try {
            byte[] vd = new byte[256]; uint ret;
            if (!DeviceIoControl(vol, FSVOL, null, 0, vd, 256, out ret, IntPtr.Zero)) return "ERR_VOL=" + Marshal.GetLastWin32Error();
            long bpc = BitConverter.ToUInt32(vd, 44), bpr = BitConverter.ToUInt32(vd, 48);
            if (bpr <= 0) bpr = 1024;
            long mftByte = BitConverter.ToInt64(vd, 64) * bpc;
            DeviceIoControl(vol, DASD, null, 0, null, 0, out ret, IntPtr.Zero);

            byte[] rec0 = new byte[(int)bpr];
            long pos; uint got;
            SetFilePointerEx(vol, mftByte, out pos, 0);
            if (!ReadFile(vol, rec0, (uint)bpr, out got, IntPtr.Zero) || got < (uint)bpr) return "ERR_REC0";
            int dataAttr = -1;
            int p = BitConverter.ToUInt16(rec0, 0x14);
            for (int g = 0; g < 24; g++) {
                if (p + 8 > (int)bpr) break;
                uint type = BitConverter.ToUInt32(rec0, p);
                if (type == 0xFFFFFFFF || type == 0) break;
                uint len = BitConverter.ToUInt32(rec0, p + 4);
                if (type == 0x80 && rec0[p + 8] == 1) { dataAttr = p; break; }
                p += (int)len;
            }
            if (dataAttr < 0) return "NO_DATA_ATTR";
            var extents = Runlist(rec0, 0, dataAttr, (int)bpr);

            byte[] buf = new byte[CHUNK];
            ulong frn = 0;
            foreach (var ext in extents) {
                long lcn = ext[0], clus = ext[1];
                if (lcn < 0) { frn += (ulong)(clus * bpc / bpr); continue; }
                long remaining = clus * bpc;
                SetFilePointerEx(vol, lcn * bpc, out pos, 0);
                while (remaining > 0) {
                    int want = (int)Math.Min((long)CHUNK, remaining);
                    if (!ReadFile(vol, buf, (uint)want, out got, IntPtr.Zero) || got == 0) break;
                    int n = (int)(got / bpr);
                    for (int i = 0; i < n; i++) ParseRecord(buf, i * (int)bpr, (int)bpr, bpc, frn++, all, dn, dp);
                    remaining -= got;
                    if (got < (uint)want) break;
                }
            }
            return null;
        } finally { vol.Close(); }
    }

    public static string Scan(string drive) {
        var all = new Dictionary<ulong, Rec>(3000000);
        var dn = new Dictionary<ulong, string>(500000);
        var dp = new Dictionary<ulong, ulong>(500000);
        string err = ParseVolume(drive, all, dn, dp);
        if (err != null) return err;
        return Summarize(all, dn, dp);
    }

    public static string Export(string drive, string outPath) {
        drive = drive.Trim().TrimEnd('\\'); if (!drive.EndsWith(":")) drive = drive + ":";
        var all = new Dictionary<ulong, Rec>(3000000);
        var dn = new Dictionary<ulong, string>(500000);
        var dp = new Dictionary<ulong, ulong>(500000);
        var sw = Stopwatch.StartNew();
        string err = ParseVolume(drive, all, dn, dp);
        if (err != null) return err;
        long parseMs = sw.ElapsedMilliseconds;
        sw.Restart();
        long raw = 0, nFiles = 0, nDirs = 0, nOrph = 0;
        var line = new StringBuilder(320);
        using (FileStream fs = new FileStream(outPath, FileMode.Create, FileAccess.Write, FileShare.None, 1 << 20))
        using (GZipStream gz = new GZipStream(fs, CompressionLevel.Optimal))
        using (StreamWriter w = new StreamWriter(gz, new UTF8Encoding(false), 1 << 20)) {
            w.NewLine = "\n";
            foreach (var kv in all) {
                Rec r = kv.Value;
                bool full = kv.Key == ROOT;
                string rel = full ? "" : ResolvePathFrom(r.Name, r.Parent, dn, dp, out full);
                if (r.IsDir) nDirs++; else nFiles++;
                line.Length = 0;
                line.Append("{\"frn\":").Append(kv.Key);
                line.Append(",\"sq\":").Append(r.Seq);
                line.Append(",\"dir\":").Append(r.IsDir ? 1 : 0);
                line.Append(",\"pf\":").Append(r.Parent);
                line.Append(",\"ps\":").Append(r.ParentSeq);
                line.Append(",\"p\":");
                string pfx = drive.EndsWith(":") ? drive + "\\" : drive + ":\\";
                JAppend(line, pfx + rel);
                if (!full && kv.Key != ROOT) { line.Append(",\"orph\":1"); nOrph++; }
                if (r.Ads != null) { line.Append(",\"ads\":"); JAppend(line, r.Ads); }
                if (r.Reparse != 0) line.Append(",\"rp\":").Append(r.Reparse);
                if (r.Base != 0) line.Append(",\"base\":").Append(r.Base);
                line.Append(",\"sz\":").Append(r.Logical);
                line.Append(",\"al\":").Append(r.Allocated);
                line.Append(",\"c\":").Append(r.SiC);
                line.Append(",\"m\":").Append(r.SiM);
                line.Append(",\"a\":").Append(r.SiA);
                line.Append(",\"fc\":").Append(r.FnC);
                line.Append(",\"fm\":").Append(r.FnM);
                line.Append(",\"fa\":").Append(r.FnA);
                line.Append(",\"at\":").Append(r.Attrs);
                line.Append(",\"rs\":").Append(r.ResData ? 1 : 0);
                line.Append('}');
                w.WriteLine(line.ToString());
                raw += line.Length + 1;
            }
        }
        long expMs = sw.ElapsedMilliseconds;
        string sha;
        using (SHA256Managed shaAlg = new SHA256Managed())
        using (FileStream fs = File.OpenRead(outPath)) {
            byte[] h = shaAlg.ComputeHash(fs);
            sha = BitConverter.ToString(h).Replace("-", "");
        }
        long comp = new FileInfo(outPath).Length;
        var sb = new StringBuilder();
        sb.AppendLine("OK drive=" + drive);
        sb.AppendLine("RECORDS=" + all.Count + " FILES=" + nFiles + " DIRS=" + nDirs + " ORPHANS=" + nOrph);
        sb.AppendLine("PARSE_MS=" + parseMs + " EXPORT_MS=" + expMs);
        sb.AppendLine("OUT=" + outPath);
        sb.AppendLine("RAW=" + raw + " GZ=" + comp + " RATIO=" + (raw > 0 ? (raw / Math.Max(comp, 1)) : 0) + "x");
        sb.AppendLine("SHA256=" + sha);
        return sb.ToString();
    }

    public static int Main(string[] args) {
        try {
            if (args.Length >= 2) { Console.Out.Write(Export(args[0], args[1])); return 0; }
            if (args.Length == 1) { Console.Out.Write(Scan(args[0])); return 0; }
            Console.Out.Write("usage: mftinv <drive:> [out.jsonl.gz]");
            return 2;
        } catch (Exception e) {
            Console.Out.Write("EXC=" + e.GetType().Name + ":" + e.Message);
            return 1;
        }
    }
}

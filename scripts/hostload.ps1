# the host side of the load record of a series, hostload-v1: every Period
# seconds the cumulative processor time of the host, of the WSL VM process, of
# its worker and compute service, of other VM processes and of itself, in 100 ns
# units, with the monotonic clock in QPC ticks. It only reads counters: one
# GetSystemTimes and one NtQuerySystemInformation per sample, no WMI. It stops
# on the stop file, when its parent is gone or after MaxHours, with a last
# line "# stop"
#
#   powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File hostload.ps1 -Out f.log -Stop f.stop [-ParentPid n] [-Period 2] [-MaxHours 24]
param(
	[Parameter(Mandatory = $true)][string]$Out,
	[Parameter(Mandatory = $true)][string]$Stop,
	[int]$ParentPid = 0,
	[double]$Period = 2,
	[double]$MaxHours = 24
)
$ErrorActionPreference = 'Stop'

Add-Type -TypeDefinition @'
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading;

namespace JimichiHostLoad {
	public static class Sampler {
		[DllImport("kernel32.dll", SetLastError = true)]
		static extern bool GetSystemTimes(out long idle, out long kernel, out long user);

		[DllImport("kernel32.dll")]
		static extern void GetSystemTimePreciseAsFileTime(out long fileTime);

		[DllImport("ntdll.dll")]
		static extern int NtQuerySystemInformation(int infoClass, IntPtr info, int length, out int returned);

		const int SystemProcessInformation = 5;
		const int StatusInfoLengthMismatch = unchecked((int)0xC0000004);

		class Proc {
			public string Name;
			public long Pid;
			public long Time;
		}

		class Snap {
			public long Mono;
			public string Wall;
			public long Busy, Total, VM, VMAux, VMOther, Self;
			public string VMPids;
			public List<Proc> Procs;
			public List<string> Found;
		}

		// the layout of SYSTEM_PROCESS_INFORMATION in a 64-bit process
		static List<Proc> Processes() {
			int length = 1 << 20;
			while (true) {
				IntPtr buf = Marshal.AllocHGlobal(length);
				try {
					int returned;
					int status = NtQuerySystemInformation(SystemProcessInformation, buf, length, out returned);
					if (status == StatusInfoLengthMismatch) {
						length = Math.Max(length * 2, returned + (1 << 16));
						continue;
					}
					if (status != 0) {
						throw new InvalidOperationException("NtQuerySystemInformation: 0x" + status.ToString("X8"));
					}
					List<Proc> list = new List<Proc>();
					long offset = 0;
					while (true) {
						IntPtr p = new IntPtr(buf.ToInt64() + offset);
						int next = Marshal.ReadInt32(p, 0);
						long user = Marshal.ReadInt64(p, 40);
						long kernel = Marshal.ReadInt64(p, 48);
						int nameBytes = Marshal.ReadInt16(p, 56) & 0xffff;
						IntPtr name = Marshal.ReadIntPtr(p, 64);
						long pid = Marshal.ReadIntPtr(p, 80).ToInt64();
						Proc proc = new Proc();
						proc.Name = (name == IntPtr.Zero || nameBytes == 0) ? "" : Marshal.PtrToStringUni(name, nameBytes / 2);
						proc.Pid = pid;
						proc.Time = user + kernel;
						list.Add(proc);
						if (next == 0) {
							break;
						}
						offset += next;
					}
					return list;
				} finally {
					Marshal.FreeHGlobal(buf);
				}
			}
		}

		static string Bare(string name) {
			if (name.EndsWith(".exe", StringComparison.OrdinalIgnoreCase)) {
				return name.Substring(0, name.Length - 4);
			}
			return name;
		}

		// vm: the WSL VM, aux: its worker and compute service, other: any other
		// VM process, which stays in the foreign time
		static string Kind(string name) {
			string n = Bare(name).ToLowerInvariant();
			if (n == "vmmemwsl") {
				return "vm";
			}
			if (n == "vmwp" || n == "vmcompute") {
				return "aux";
			}
			if (n.StartsWith("vmmem")) {
				return "other";
			}
			return "";
		}

		static Snap Take(long self) {
			Snap s = new Snap();
			s.Mono = Stopwatch.GetTimestamp();
			long ft;
			GetSystemTimePreciseAsFileTime(out ft);
			s.Wall = DateTime.FromFileTimeUtc(ft).ToString("yyyy-MM-dd'T'HH:mm:ss.fffffff'Z'", CultureInfo.InvariantCulture);
			long idle, kernel, user;
			if (!GetSystemTimes(out idle, out kernel, out user)) {
				throw new InvalidOperationException("GetSystemTimes: " + Marshal.GetLastWin32Error());
			}
			s.Busy = kernel + user - idle;
			s.Total = kernel + user;
			s.Procs = Processes();
			s.Found = new List<string>();
			List<long> vmPids = new List<long>();
			foreach (Proc p in s.Procs) {
				if (p.Pid == self) {
					s.Self += p.Time;
					continue;
				}
				string kind = Kind(p.Name);
				if (kind == "") {
					continue;
				}
				s.Found.Add(Bare(p.Name) + ":" + p.Pid.ToString(CultureInfo.InvariantCulture));
				if (kind == "vm") {
					s.VM += p.Time;
					vmPids.Add(p.Pid);
				} else if (kind == "aux") {
					s.VMAux += p.Time;
				} else {
					s.VMOther += p.Time;
				}
			}
			vmPids.Sort();
			List<string> pids = new List<string>();
			foreach (long pid in vmPids) {
				pids.Add(pid.ToString(CultureInfo.InvariantCulture));
			}
			s.VMPids = string.Join(",", pids.ToArray());
			return s;
		}

		// the process name with the largest growth since the previous top,
		// summed over its processes, without Idle, the VM processes and itself
		static string Top(Snap before, Snap now, long self, double qpf) {
			Dictionary<long, Proc> old = new Dictionary<long, Proc>();
			foreach (Proc p in before.Procs) {
				old[p.Pid] = p;
			}
			Dictionary<string, long> grown = new Dictionary<string, long>();
			foreach (Proc p in now.Procs) {
				if (p.Pid == 0 || p.Pid == self || Kind(p.Name) != "") {
					continue;
				}
				long d = p.Time;
				Proc o;
				if (old.TryGetValue(p.Pid, out o) && o.Name == p.Name) {
					d -= o.Time;
				}
				string name = Bare(p.Name);
				long sum;
				grown.TryGetValue(name, out sum);
				grown[name] = sum + d;
			}
			string top = "";
			long most = -1;
			foreach (KeyValuePair<string, long> kv in grown) {
				if (kv.Value > most) {
					top = kv.Key;
					most = kv.Value;
				}
			}
			double seconds = (now.Mono - before.Mono) / qpf;
			if (top == "" || seconds <= 0) {
				return "";
			}
			double cores = most / 1e7 / seconds;
			return " top=" + top.Replace(' ', '_').Replace('=', '_') + ":" + cores.ToString("F2", CultureInfo.InvariantCulture);
		}

		static string Line(Snap s, string top) {
			CultureInfo c = CultureInfo.InvariantCulture;
			return s.Wall + " mono=" + s.Mono.ToString(c) + " busy=" + s.Busy.ToString(c) + " total=" + s.Total.ToString(c) +
				" vm=" + s.VM.ToString(c) + " vmaux=" + s.VMAux.ToString(c) + " vmother=" + s.VMOther.ToString(c) +
				" self=" + s.Self.ToString(c) + " vmpids=" + s.VMPids + top;
		}

		static bool Done(string stop, Process parent, long end) {
			if (File.Exists(stop) || Stopwatch.GetTimestamp() >= end) {
				return true;
			}
			if (parent == null) {
				return false;
			}
			try {
				return parent.HasExited;
			} catch (InvalidOperationException) {
				return true;
			}
		}

		public static void Run(string output, string stop, int parentPid, double period, double maxHours) {
			if (IntPtr.Size != 8) {
				throw new InvalidOperationException("hostload.ps1 needs a 64-bit PowerShell");
			}
			if (!(period > 0)) {
				throw new ArgumentException("Period must be above 0");
			}
			Process parent = null;
			if (parentPid > 0) {
				try {
					parent = Process.GetProcessById(parentPid);
				} catch (ArgumentException) {
					return;
				}
			}
			long self = Process.GetCurrentProcess().Id;
			double qpf = Stopwatch.Frequency;
			long step = (long)(period * qpf);
			long start = Stopwatch.GetTimestamp();
			long end = start + (long)(maxHours * 3600 * qpf);
			CultureInfo c = CultureInfo.InvariantCulture;
			using (StreamWriter w = new StreamWriter(new FileStream(output, FileMode.Create, FileAccess.Write, FileShare.ReadWrite | FileShare.Delete), new UTF8Encoding(false))) {
				w.NewLine = "\n";
				w.AutoFlush = true;
				Snap last = null, topped = null;
				long k = 0;
				int count = 0;
				while (true) {
					Snap s = Take(self);
					if (last == null) {
						w.WriteLine("# hostload-v1 os=windows cpus=" + Environment.ProcessorCount.ToString(c) + " hz=10000000 qpf=" +
							Stopwatch.Frequency.ToString(c) + " period=" + period.ToString("R", c) + " vmproc=" + string.Join(",", s.Found.ToArray()) +
							" tool=hostload.ps1");
						topped = s;
					}
					string top = "";
					count++;
					if (count % 5 == 0) {
						top = Top(topped, s, self, qpf);
						topped = s;
					}
					w.WriteLine(Line(s, top));
					last = s;
					k++;
					long now = Stopwatch.GetTimestamp();
					if (start + k * step <= now) {
						k = (now - start) / step + 1;
					}
					long due = start + k * step;
					while (!Done(stop, parent, end)) {
						long left = due - Stopwatch.GetTimestamp();
						if (left <= 0) {
							break;
						}
						Thread.Sleep((int)Math.Min(200, Math.Max(1, left * 1000 / Stopwatch.Frequency)));
					}
					if (Done(stop, parent, end)) {
						break;
					}
				}
				long ft;
				GetSystemTimePreciseAsFileTime(out ft);
				w.WriteLine("# stop " + DateTime.FromFileTimeUtc(ft).ToString("yyyy-MM-dd'T'HH:mm:ss.fffffff'Z'", c));
			}
		}
	}
}
'@

[JimichiHostLoad.Sampler]::Run($Out, $Stop, $ParentPid, $Period, $MaxHours)

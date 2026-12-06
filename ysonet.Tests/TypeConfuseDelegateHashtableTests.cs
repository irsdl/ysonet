using System;
using System.Collections;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Reflection;
using System.Runtime.Serialization;
using System.Runtime.Serialization.Formatters.Binary;
using System.Text;
using ysonet.Generators;
using ysonet.Helpers;
using ysonet.Helpers.Core;
using ysonet.Interactive;

namespace ysonet.Tests
{
    internal partial class Tests
    {
        private const string TcdHashtableGadget = "TypeConfuseDelegateHashtable";
        private const string TcdHashtableFocusedVar = "YSONET_TCD_HASHTABLE_FOCUSED";
        private const string TcdHashtableArchitectureArtifactPattern =
            "ysonet_tcd_hashtable_arch_*";

        private static readonly string[] TcdHashtableFormatters =
        {
            Formatters.BinaryFormatter,
            Formatters.SoapFormatter,
            Formatters.LosFormatter,
            Formatters.NetDataContractSerializer,
        };

        private static void RunTypeConfuseDelegateHashtableTests(TestRunOptions options)
        {
            try
            {
                SweepStaleArtifacts(AppDomain.CurrentDomain.BaseDirectory,
                    StaleArtifactAge, TcdHashtableArchitectureArtifactPattern, null);
            }
            catch { /* housekeeping only; never fail a run over it */ }

            Run("The Hashtable TCD gadget declares its measured public contract",
                TypeConfuseDelegateHashtableDeclaresItsContract);
            Run("The Hashtable TCD hash models match fixed x86 and x64 vectors",
                TypeConfuseDelegateHashtableHashModelsMatchVectors);
            Run("The Hashtable TCD BinaryFormatter graph exposes its exact legacy record",
                TypeConfuseDelegateHashtableGraphIsExplicit);
            Run("The Hashtable TCD solver is deterministic and selects one branch",
                TypeConfuseDelegateHashtableSolverIsDeterministic);
            Run("The Hashtable TCD input and formatter boundaries are explicit",
                TypeConfuseDelegateHashtableBoundariesAreExplicit);
            Run("The Hashtable TCD refuses randomized local hashing before deserialize",
                TypeConfuseDelegateHashtableRandomizedPreflightRefuses);
            Run("The Hashtable TCD fires raw and minified on x86 and x64",
                TypeConfuseDelegateHashtableArchitectureMatrixFires);
        }

        private static int RunTypeConfuseDelegateHashtableFocused()
        {
            SweepStaleTestArtifacts();
            FireBackend.Select(ResolveTestArtifactDir());
            RunTypeConfuseDelegateHashtableTests(null);
            Console.Error.WriteLine();
            TestEnvironment.WriteReport(Console.Error);
            Console.Error.WriteLine();
            Console.Error.WriteLine("Passed: " + _passed + "  Failed: " + _failed
                + "  Environment-skipped: " + TestEnvironment.EnvironmentSkipCount);
            RemoveEmptyRunDirectories();
            return TestEnvironment.ExitCode(_failed);
        }

        private static void TypeConfuseDelegateHashtableDeclaresItsContract()
        {
            IGenerator gadget = Gadget(TcdHashtableGadget);
            AssertEqual(CommandInputType.ShellCommand, gadget.CommandInput(),
                "the default form takes a shell command");
            AssertTrue(!gadget.SupportsLegacyFx(),
                "the ComparisonComparer graph refuses --legacyfx");
            AssertEqual(0, gadget.Variants().Count,
                "the Hashtable graph is a separate gadget, not another root variant");

            AssertEqual(TcdHashtableFormatters.Length,
                gadget.SupportedFormatters().Count,
                "every advertised formatter has an architecture effect cell");
            foreach (string formatter in TcdHashtableFormatters)
                AssertTrue(gadget.IsSupported(formatter), formatter + " is advertised");
            foreach (string excluded in new[]
            {
                Formatters.DataContractSerializer,
                Formatters.DataContractJsonSerializer,
                Formatters.FastJson,
                Formatters.FsPickler,
                Formatters.JavaScriptSerializer,
                Formatters.JsonNet,
                Formatters.MessagePackTypeless,
                Formatters.MessagePackTypelessLz4,
                Formatters.SharpSerializerBinary,
                Formatters.SharpSerializerXml,
                Formatters.Xaml,
                Formatters.XmlSerializer,
                Formatters.YamlDotNet,
            })
                AssertTrue(!gadget.IsSupported(excluded),
                    excluded + " cannot rebuild the multicast delegate state");

            GadgetFacetSet facets = gadget.Facets();
            AssertTrue(facets.Kinds.Contains(PayloadKind.CodeExecution),
                "the kind is code execution");
            AssertTrue(facets.Requirements.Contains(GadgetRequirement.BuiltIn),
                "the graph uses framework types only");
            AssertTrue(facets.Requirements.Contains(GadgetRequirement.NetFramework),
                "the graph is .NET Framework-specific");
            AssertEqual(1, facets.Versions.Count,
                "only the measured target runtime is claimed");
            AssertEqual(RuntimeVersion.NetFx481, facets.Versions[0],
                "the measured target is .NET Framework 4.8.1");
            AssertTrue(gadget.Labels().Contains(GadgetTags.Independent),
                "the gadget owns its whole graph");
            AssertEqual(1, gadget.Labels().Count,
                "the public gadget declares exactly one label");
            AssertTrue(!gadget.Labels().Contains(GadgetTags.Private),
                "the gadget is published");
            AssertTrue(Has(GadgetRegistry.GetGadgetNames(), TcdHashtableGadget),
                "the public gadget appears in the default listing");
            AssertTrue(Has(GadgetRegistry.GetGadgetNames(true), TcdHashtableGadget),
                "the public gadget appears when private modules are included");
            AssertTrue(!PrivateModulePolicy.IsPrivate(gadget),
                "the registry policy reads the gadget as public");
            AssertTrue(GadgetRegistry.GadgetExists(TcdHashtableGadget),
                "the public gadget resolves by name");
            AssertTrue(Has(GadgetRegistry.GetGadgetNames(), "TypeConfuseDelegate"),
                "the public TypeConfuseDelegate sibling remains listed");

            OptionField exact = FindField(OptionField.FromOptionSet(gadget.Options()),
                TypeConfuseDelegateHashtableGenerator.ExactArgvOptionName);
            AssertTrue(exact != null && !exact.TakesValue,
                "--exactargv is a flag");
            AssertTrue(exact != null
                    && (exact.Description ?? "").Contains("x86-only")
                    && (exact.Description ?? "").Contains("--rawcmd"),
                "its help states both boundaries");
        }

        private static void TypeConfuseDelegateHashtableHashModelsMatchVectors()
        {
            // Captured from fresh x86 and x64 .NET Framework 4.8.1 processes. The embedded
            // null distinguishes the length-based x86 loop from the null-terminated x64 one.
            var vectors = new[]
            {
                new TcdHashtableHashVector("", 757602046, 371857150),
                new TcdHashtableHashVector("a", 1305130943, 372029373),
                new TcdHashtableHashVector("abcd", 1594742810, 483262998),
                new TcdHashtableHashVector("ab\0cd", 270648827, 1093630535),
                new TcdHashtableHashVector("cmd.exe", 2078431563, 961752280),
                new TcdHashtableHashVector("/c exit /b 0", 1464163978, 781699009),
            };

            foreach (TcdHashtableHashVector vector in vectors)
            {
                AssertEqual(vector.X86,
                    TypeConfuseDelegateHashtableGenerator.LegacyHashX86(vector.Text),
                    "x86 hash vector for " + HashDisplay(vector.Text));
                AssertEqual(vector.X64,
                    TypeConfuseDelegateHashtableGenerator.LegacyHashX64(vector.Text),
                    "x64 hash vector for " + HashDisplay(vector.Text));
            }

            AssertEqual(
                TypeConfuseDelegateHashtableGenerator.LegacyHashX64("ab"),
                TypeConfuseDelegateHashtableGenerator.LegacyHashX64("ab\0private"),
                "the serviced x64 hash stops at U+0000");
            AssertTrue(
                TypeConfuseDelegateHashtableGenerator.LegacyHashX86("ab")
                    != TypeConfuseDelegateHashtableGenerator.LegacyHashX86("ab\0private"),
                "the x86 hash includes the length and characters after U+0000");
        }

        private static string HashDisplay(string value)
        {
            return "\"" + value.Replace("\0", "\\0") + "\"";
        }

        private static void TypeConfuseDelegateHashtableGraphIsExplicit()
        {
            foreach (bool minify in new[] { false, true })
            {
                RunResult generated = GenerateTcdHashtable(
                    Formatters.BinaryFormatter, minify,
                    "echo hashtable-capture", false, false, false);
                AssertTrue(generated.Success,
                    "BinaryFormatter " + (minify ? "minified" : "raw")
                        + " generates: " + generated.ErrorMessage);
                if (!generated.Success) continue;

                object root;
                var formatter = new BinaryFormatter();
                formatter.Binder = new TcdHashtableCaptureBinder();
                using (MemoryStream stream = new MemoryStream(Bytes(generated.Raw)))
                    root = formatter.Deserialize(stream);

                object[] branches = root as object[];
                AssertTrue(branches != null && branches.Length == 2,
                    "the default root is an ordered two-branch object[]");
                if (branches == null || branches.Length != 2) continue;

                int x86Triggers = 0;
                int x64Triggers = 0;
                for (int i = 0; i < branches.Length; i++)
                {
                    TcdHashtableCapture table = branches[i] as TcdHashtableCapture;
                    AssertTrue(table != null, "branch " + i + " is the captured Hashtable");
                    if (table == null) continue;
                    AssertEqual("LoadFactor,Version,Comparer,HashCodeProvider,HashSize,Keys,Values,KeyComparer",
                        string.Join(",", table.MemberNames.ToArray()),
                        "branch " + i + " writes the exact legacy member order");
                    AssertEqual(0.72f, table.LoadFactor,
                        "branch " + i + " keeps Hashtable's captured load factor");
                    AssertEqual(2, table.Version, "branch " + i + " version");
                    AssertEqual(3, table.HashSize,
                        "branch " + i + " avoids an insert-time expansion");
                    AssertTrue(table.HashCodeProvider == null,
                        "branch " + i + " uses the key's own string hash");
                    AssertTrue(table.KeyComparer == null,
                        "branch " + i + " selects the legacy CompatibleComparer path");
                    AssertTrue(table.Values != null && table.Values.Length == 2,
                        "branch " + i + " has two aligned values");
                    AssertTrue(table.Keys != null && table.Keys.Length == 2,
                        "branch " + i + " has two ordered keys");
                    if (table.Keys == null || table.Keys.Length != 2) continue;

                    string executable = (string)table.Keys[0];
                    string arguments = (string)table.Keys[1];
                    AssertEqual("cmd", executable,
                        "branch " + i + " stores the executable first");
                    AssertTrue(arguments.StartsWith("/c echo hashtable-capture"
                            + TypeConfuseDelegateHashtableGenerator.ShellCommentPrefix,
                            StringComparison.Ordinal),
                        "branch " + i + " keeps the command then the inert comment");
                    string suffix = arguments.Substring(arguments.Length - 8);
                    AssertTrue(AllFromAlphabet(suffix),
                        "branch " + i + " has an inspectable eight-character filler");

                    if (TypeConfuseDelegateHashtableGenerator.LegacyHashX86(executable)
                        == TypeConfuseDelegateHashtableGenerator.LegacyHashX86(arguments))
                        x86Triggers++;
                    if (TypeConfuseDelegateHashtableGenerator.LegacyHashX64(executable)
                        == TypeConfuseDelegateHashtableGenerator.LegacyHashX64(arguments))
                        x64Triggers++;

                    AssertTrue(table.Comparer != null
                            && table.Comparer.GetType().FullName.StartsWith(
                                "System.Collections.Generic.ComparisonComparer`1",
                                StringComparison.Ordinal),
                        "branch " + i + " carries ComparisonComparer<string>");
                    AssertConfusedComparer(table.Comparer, "branch " + i);
                }
                AssertEqual(1, x86Triggers, "exactly one branch collides under x86");
                AssertEqual(1, x64Triggers, "exactly one branch collides under x64");

                string wire = Encoding.UTF8.GetString(Bytes(generated.Raw));
                AssertTrue(!wire.Contains("HashtableMarshal")
                        && !wire.Contains(TcdHashtableGadget)
                        && !wire.Contains("YsonetTcdHashtable"),
                    "no generation-only type name survives in BinaryFormatter");
                AssertTrue(!wire.Contains("Workflow") && !wire.Contains("PowerShell"),
                    "the graph has no Workflow or PowerShell dependency");
            }

            foreach (string formatterName in new[]
            {
                Formatters.SoapFormatter,
                Formatters.NetDataContractSerializer,
            })
            {
                RunResult generated = GenerateTcdHashtable(formatterName, false,
                    "echo xml-wire", false, false, false);
                AssertTrue(generated.Success,
                    formatterName + " generates: " + generated.ErrorMessage);
                string wire = Text(generated.Raw);
                AssertTrue(wire.Contains("Hashtable")
                        && wire.Contains("ComparisonComparer"),
                    formatterName + " exposes the real target graph");
                AssertTrue(!wire.Contains("YsonetTcdHashtable")
                        && !wire.Contains("HashtableMarshal"),
                    formatterName + " leaks no generation alias or marshal");
            }
        }

        private static void AssertConfusedComparer(IComparer comparer, string label)
        {
            if (comparer == null) return;
            FieldInfo field = comparer.GetType().GetField("_comparison",
                BindingFlags.Instance | BindingFlags.NonPublic);
            Delegate comparison = field == null ? null : field.GetValue(comparer) as Delegate;
            Delegate[] slots = comparison == null
                ? new Delegate[0] : comparison.GetInvocationList();
            AssertTrue(slots.Length == 2,
                label + " comparison has exactly two invocation entries");
            if (slots.Length != 2) return;
            AssertTrue(slots[0].Method.DeclaringType == typeof(string)
                    && slots[0].Method.Name == "CompareOrdinal",
                label + " slot 0 is the harmless ordinal comparison");
            AssertTrue(slots[1].Method.DeclaringType == typeof(Process)
                    && slots[1].Method.Name == "Start",
                label + " slot 1 is Process.Start(string,string)");
            AssertEqual(2, slots[1].Method.GetParameters().Length,
                label + " uses the documented exact-arity overload");
        }

        private static bool AllFromAlphabet(string value)
        {
            if (value == null || value.Length != 8) return false;
            foreach (char c in value)
                if (TypeConfuseDelegateHashtableGenerator.SolverAlphabet.IndexOf(c) < 0)
                    return false;
            return true;
        }

        private static void TypeConfuseDelegateHashtableSolverIsDeterministic()
        {
            foreach (string command in new[]
            {
                "echo short",
                "echo two  spaces",
                "echo \"quoted text\"",
                "echo Unicode-\u03bb-\u6f22\u5b57",
                "echo " + new string('x', 2048),
            })
            {
                RunResult first = GenerateTcdHashtable(Formatters.BinaryFormatter,
                    false, command, false, false, false);
                RunResult second = GenerateTcdHashtable(Formatters.BinaryFormatter,
                    false, command, false, false, false);
                AssertTrue(first.Success && second.Success,
                    "the bounded solver handles " + HashDisplay(command) + ": "
                        + first.ErrorMessage + second.ErrorMessage);
                if (first.Success && second.Success)
                    AssertTrue(BytesEqual(Bytes(first.Raw), Bytes(second.Raw)),
                        "identical input produces byte-identical output for "
                            + HashDisplay(command));
            }
        }

        private static void TypeConfuseDelegateHashtableBoundariesAreExplicit()
        {
            RunResult rawDefault = GenerateTcdHashtable(Formatters.BinaryFormatter,
                false, "cmd.exe /c exit 0", true, false, false);
            AssertTrue(!rawDefault.Success
                    && (rawDefault.ErrorMessage ?? "").Contains("--exactargv"),
                "--rawcmd refuses the shell-comment form");

            RunResult rawExact = GenerateTcdHashtable(Formatters.BinaryFormatter,
                false, "cmd.exe /c exit 0", true, true, false);
            AssertTrue(rawExact.Success,
                "--rawcmd --exactargv generates: " + rawExact.ErrorMessage);
            RunResult onePart = GenerateTcdHashtable(Formatters.BinaryFormatter,
                false, "cmd.exe", true, true, false);
            AssertTrue(onePart.Success,
                "the exact form supports a one-part raw command: " + onePart.ErrorMessage);

            RunResult equalKeys = GenerateTcdHashtable(Formatters.BinaryFormatter,
                false, "same same", true, true, false);
            AssertTrue(!equalKeys.Success
                    && (equalKeys.ErrorMessage ?? "").Contains("distinct"),
                "the exact form refuses equal Hashtable keys");

            RunResult operatorNull = GenerateTcdHashtable(Formatters.BinaryFormatter,
                false, "cmd.exe /c before\0after", true, true, false);
            AssertTrue(operatorNull.Success,
                "an operator-supplied U+0000 is preserved rather than mistaken for the "
                    + "gadget delimiter: " + operatorNull.ErrorMessage);

            foreach (string xmlFormatter in new[]
                { Formatters.SoapFormatter, Formatters.NetDataContractSerializer })
            {
                RunResult refused = GenerateTcdHashtable(xmlFormatter,
                    false, "cmd.exe /c exit 0", true, true, false);
                AssertTrue(!refused.Success
                        && (refused.ErrorMessage ?? "").Contains("U+0000"),
                    xmlFormatter + " refuses the XML-illegal exact form");
            }

            InputArgs legacyArgs = TcdHashtableInput("echo legacy", false, false, false);
            legacyArgs.LegacyFx = true;
            RunResult legacy = RunTcdHashtable(Formatters.BinaryFormatter, legacyArgs);
            AssertTrue(!legacy.Success
                    && (legacy.ErrorMessage ?? "").Contains("--legacyfx"),
                "--legacyfx is refused at the runtime boundary");

            RunResult unsupported = GenerateTcdHashtable(Formatters.JsonNet,
                false, "echo unsupported", false, false, false);
            AssertTrue(!unsupported.Success
                    && (unsupported.ErrorMessage ?? "").Contains("not supported"),
                "a public-member formatter is refused before graph construction");

            string commandFile = TestArtifactPath("tcd_hashtable_command.txt");
            try
            {
                File.WriteAllText(commandFile, "echo from-file");
                InputArgs fromFileArgs = TcdHashtableInput(
                    "unused", false, false, false);
                fromFileArgs.CmdFromFile = commandFile;
                RunResult fromFile = RunTcdHashtable(
                    Formatters.BinaryFormatter, fromFileArgs);
                AssertTrue(fromFile.Success,
                    "the command-from-file path is honored: " + fromFile.ErrorMessage);
            }
            finally { SafeDelete(commandFile); }
        }

        private static void TypeConfuseDelegateHashtableRandomizedPreflightRefuses()
        {
            using (FireTarget fire = FireBackend.Create("tcd_hashtable_randomized"))
            {
                string baseDirectory = AppDomain.CurrentDomain.BaseDirectory;
                string sourceExe = Path.Combine(baseDirectory, "ysonet.exe");
                AssertTrue(File.Exists(sourceExe),
                    "the staged product exists for the randomized-hash preflight child");
                if (!File.Exists(sourceExe)) return;

                string token = Process.GetCurrentProcess().Id + "_"
                    + Guid.NewGuid().ToString("N");
                string childExe = Path.Combine(baseDirectory,
                    "ysonet_tcd_hashtable_random_" + token + ".exe");
                string childConfig = childExe + ".config";
                try
                {
                    File.Copy(sourceExe, childExe, true);
                    File.WriteAllText(childConfig,
                        "<?xml version=\"1.0\"?><configuration><runtime>"
                        + "<UseRandomizedStringHashAlgorithm enabled=\"1\"/>"
                        + "</runtime></configuration>");

                    ProcessStartInfo start = new ProcessStartInfo(childExe);
                    start.UseShellExecute = false;
                    start.CreateNoWindow = true;
                    start.RedirectStandardOutput = true;
                    start.RedirectStandardError = true;
                    start.Arguments = "-g " + TcdHashtableGadget
                        + " -f BinaryFormatter --rawcmd --exactargv -t -o base64 -c "
                        + QuoteTcdHashtableArgument(fire.Command);
                    string output;
                    int exitCode;
                    using (Process child = Process.Start(start))
                    {
                        bool exited = child.WaitForExit(30000);
                        if (!exited)
                        {
                            try { child.Kill(); } catch { }
                            throw new Exception("randomized-hash preflight child timed out");
                        }
                        output = child.StandardOutput.ReadToEnd()
                            + child.StandardError.ReadToEnd();
                        exitCode = child.ExitCode;
                    }
                    AssertTrue(output.Contains("String.GetHashCode")
                            && output.Contains("Randomized string hashing"),
                        "local -t reports the behavioral hash mismatch before deserialize: "
                            + output);
                    AssertTrue(!fire.Wait(500),
                        "the randomized-hash child never deserializes the graph");
                    AssertTrue(exitCode != 0 || output.Contains("Error generating payload"),
                        "the CLI reports a refused generation outcome");
                }
                finally
                {
                    SafeDelete(childConfig);
                    SafeDelete(childExe);
                }
            }
        }

        private static string QuoteTcdHashtableArgument(string value)
        {
            return "\"" + (value ?? "").Replace("\"", "\\\"") + "\"";
        }

        private static void TypeConfuseDelegateHashtableArchitectureMatrixFires()
        {
            TcdHashtableArchitectureHosts hosts = ResolveTcdHashtableArchitectureHosts();
            AssertTrue(hosts != null,
                "the explicit x86/x64 product deserializer hosts are prepared");
            if (hosts == null) return;

            var failures = new List<string>();
            try
            {
                foreach (string formatter in TcdHashtableFormatters)
                    foreach (bool minify in new[] { false, true })
                        foreach (string architecture in new[] { "x86", "x64" })
                        {
                            using (FireTarget fire = CreateSolvableTcdHashtableFireTarget(
                                "tcd_hashtable_" + architecture + "_" + formatter
                                    + (minify ? "_min" : "_raw"),
                                formatter, minify, false))
                            {
                                string cell = architecture + " " + formatter
                                    + (minify ? " minified" : " raw");
                                RunResult generated = GenerateTcdHashtable(formatter,
                                    minify, fire.Command, false, false, false);
                                if (!generated.Success)
                                {
                                    failures.Add(cell + " generation: "
                                        + generated.ErrorMessage);
                                    continue;
                                }
                                TcdHashtableChildResult child = RunTcdHashtableChild(
                                    architecture == "x86" ? hosts.X86 : hosts.X64,
                                    generated.Raw, formatter);
                                if (!fire.Wait(MarkerWaitMs))
                                {
                                    failures.Add(cell + " wrote no exact sink record; child="
                                        + child.ExitCode + " output=" + child.Output);
                                    continue;
                                }
                                if (!child.Output.Contains("bits="
                                    + (architecture == "x86" ? "32" : "64")))
                                    failures.Add(cell + " ran the wrong child: " + child.Output);
                                else
                                    RuntimeBuild.RecordFired(TcdHashtableGadget);
                            }
                        }

                foreach (string formatter in new[]
                    { Formatters.BinaryFormatter, Formatters.LosFormatter })
                    foreach (bool minify in new[] { false, true })
                    {
                        using (FireTarget fire = CreateSolvableTcdHashtableFireTarget(
                            "tcd_hashtable_exact_x86_" + formatter
                                + (minify ? "_min" : "_raw"),
                            formatter, minify, true))
                        {
                            string cell = "x86 exact-argv " + formatter
                                + (minify ? " minified" : " raw");
                            RunResult generated = GenerateTcdHashtable(formatter,
                                minify, fire.Command, true, true, false);
                            if (!generated.Success)
                            {
                                failures.Add(cell + " generation: "
                                    + generated.ErrorMessage);
                                continue;
                            }
                            TcdHashtableChildResult child = RunTcdHashtableChild(
                                hosts.X86, generated.Raw, formatter);
                            if (!fire.Wait(MarkerWaitMs))
                                failures.Add(cell + " did not preserve the sink argument; child="
                                    + child.ExitCode + " output=" + child.Output);
                            else if (!child.Output.Contains("bits=32"))
                                failures.Add(cell + " ran the wrong child: " + child.Output);
                        }
                    }

                AssertTrue(failures.Count == 0,
                    "Hashtable architecture/effect cells failed (" + failures.Count + "):\n  "
                        + string.Join("\n  ", failures.ToArray()));
            }
            finally
            {
                SafeDelete(hosts.X86Config);
                SafeDelete(hosts.X64Config);
                SafeDelete(hosts.X86);
                SafeDelete(hosts.X64);
            }
        }

        // The gadget intentionally has a bounded collision search and explicitly refuses
        // the small set of command strings for which that alphabet has no solution. A fresh
        // test-sink token changes the command, so choose a valid test-owned input before
        // measuring the formatter/architecture cell; otherwise the effect matrix is flaky.
        private static FireTarget CreateSolvableTcdHashtableFireTarget(
            string tag, string formatter, bool minify, bool exactArguments)
        {
            const int MaxAttempts = 32;
            string lastError = null;
            for (int attempt = 0; attempt < MaxAttempts; attempt++)
            {
                FireTarget fire = FireBackend.Create(tag + "_candidate_" + attempt);
                RunResult preflight = GenerateTcdHashtable(formatter, minify,
                    fire.Command, exactArguments, exactArguments, false);
                if (preflight.Success)
                    return fire;

                lastError = preflight.ErrorMessage;
                fire.Dispose();
                if (lastError == null || lastError.IndexOf("No deterministic",
                        StringComparison.Ordinal) < 0)
                    break;
            }

            throw new InvalidOperationException("Could not prepare a solvable "
                + "Hashtable effect input after " + MaxAttempts + " attempts: "
                + lastError);
        }

        private static TcdHashtableArchitectureHosts
            ResolveTcdHashtableArchitectureHosts()
        {
            string directory = AppDomain.CurrentDomain.BaseDirectory;
            string source = Path.Combine(directory, "ysonet.exe");
            string sourceConfig = source + ".config";
            AssertTrue(File.Exists(source), "the staged product host exists: " + source);
            if (!File.Exists(source))
                return null;
            string token = RunToken;
            string x86 = Path.Combine(directory,
                "ysonet_tcd_hashtable_arch_x86_" + token + ".exe");
            string x64 = Path.Combine(directory,
                "ysonet_tcd_hashtable_arch_x64_" + token + ".exe");
            string x86Config = x86 + ".config";
            string x64Config = x64 + ".config";
            File.Copy(source, x86, true);
            File.Copy(source, x64, true);
            if (File.Exists(sourceConfig))
            {
                File.Copy(sourceConfig, x86Config, true);
                File.Copy(sourceConfig, x64Config, true);
            }
            SetTcdHashtableCorFlags(x86, true);
            SetTcdHashtableCorFlags(x64, false);
            return new TcdHashtableArchitectureHosts
            {
                X86 = x86,
                X64 = x64,
                X86Config = x86Config,
                X64Config = x64Config,
            };
        }

        private static void SetTcdHashtableCorFlags(string file, bool require32Bit)
        {
            const uint IlOnly = 0x00000001;
            const uint Requires32Bit = 0x00000002;
            const uint Prefers32Bit = 0x00020000;
            using (FileStream stream = new FileStream(file, FileMode.Open,
                FileAccess.ReadWrite, FileShare.Read))
            using (BinaryReader reader = new BinaryReader(stream))
            using (BinaryWriter writer = new BinaryWriter(stream))
            {
                stream.Position = 0x3c;
                int pe = reader.ReadInt32();
                stream.Position = pe;
                AssertEqual(0x00004550U, reader.ReadUInt32(),
                    "the architecture host has a PE signature");
                stream.Position = pe + 6;
                ushort sections = reader.ReadUInt16();
                stream.Position = pe + 20;
                ushort optionalSize = reader.ReadUInt16();
                long optional = pe + 24;
                stream.Position = optional;
                ushort magic = reader.ReadUInt16();
                long directories = optional + (magic == 0x20b ? 112 : 96);
                stream.Position = directories + (14 * 8);
                uint cliRva = reader.ReadUInt32();
                long sectionTable = optional + optionalSize;
                long cliOffset = -1;
                for (int i = 0; i < sections; i++)
                {
                    stream.Position = sectionTable + (i * 40) + 8;
                    uint virtualSize = reader.ReadUInt32();
                    uint virtualAddress = reader.ReadUInt32();
                    uint rawSize = reader.ReadUInt32();
                    uint rawPointer = reader.ReadUInt32();
                    uint span = Math.Max(virtualSize, rawSize);
                    if (cliRva >= virtualAddress && cliRva < virtualAddress + span)
                    {
                        cliOffset = rawPointer + (cliRva - virtualAddress);
                        break;
                    }
                }
                AssertTrue(cliOffset >= 0,
                    "the architecture host's CLR header maps to a PE section");
                if (cliOffset < 0) return;
                stream.Position = cliOffset + 16;
                uint flags = reader.ReadUInt32();
                AssertTrue((flags & IlOnly) != 0,
                    "the staged product is an IL-only AnyCPU assembly");
                flags &= ~(Requires32Bit | Prefers32Bit);
                if (require32Bit) flags |= Requires32Bit;
                stream.Position = cliOffset + 16;
                writer.Write(flags);
            }
        }

        private static TcdHashtableChildResult RunTcdHashtableChild(
            string product, object raw, string formatter)
        {
            string payload = TestArtifactPath("ysonet_tcd_hashtable_payload_"
                + Guid.NewGuid().ToString("N") + ".bin");
            try
            {
                File.WriteAllBytes(payload, Bytes(raw));
                ProcessStartInfo start = new ProcessStartInfo(product);
                start.UseShellExecute = false;
                start.CreateNoWindow = true;
                start.RedirectStandardOutput = true;
                start.RedirectStandardError = true;
                start.EnvironmentVariables[IsolatedSelfTest.PayloadFileVar] = payload;
                start.EnvironmentVariables[IsolatedSelfTest.FormatterVar] = formatter;
                start.EnvironmentVariables[IsolatedSelfTest.ReportArchitectureVar] = "1";
                return RunTcdHashtableProcess(start, 30000);
            }
            finally { SafeDelete(payload); }
        }

        private static TcdHashtableChildResult RunTcdHashtableProcess(
            ProcessStartInfo start, int timeoutMs)
        {
            using (Process child = Process.Start(start))
            {
                StringBuilder output = new StringBuilder();
                object outputLock = new object();
                child.OutputDataReceived += delegate (object sender,
                    DataReceivedEventArgs eventArgs)
                {
                    if (eventArgs.Data != null)
                        lock (outputLock) output.AppendLine(eventArgs.Data);
                };
                child.ErrorDataReceived += delegate (object sender,
                    DataReceivedEventArgs eventArgs)
                {
                    if (eventArgs.Data != null)
                        lock (outputLock) output.AppendLine(eventArgs.Data);
                };
                child.BeginOutputReadLine();
                child.BeginErrorReadLine();
                if (!child.WaitForExit(timeoutMs))
                {
                    try { child.Kill(); } catch { }
                    try { child.WaitForExit(2000); } catch { }
                    return new TcdHashtableChildResult
                    {
                        ExitCode = -1,
                        Output = "child timed out: " + LockedTcdHashtableOutput(
                            output, outputLock),
                    };
                }
                System.Threading.Thread.Sleep(100);
                return new TcdHashtableChildResult
                {
                    ExitCode = child.ExitCode,
                    Output = LockedTcdHashtableOutput(output, outputLock),
                };
            }
        }

        private static string LockedTcdHashtableOutput(
            StringBuilder output, object outputLock)
        {
            lock (outputLock) return output.ToString();
        }

        private static RunResult GenerateTcdHashtable(string formatter,
            bool minify, string command, bool rawCommand, bool exactArguments,
            bool localTest)
        {
            return RunTcdHashtable(formatter,
                TcdHashtableInput(command, rawCommand, minify,
                    exactArguments, localTest));
        }

        private static InputArgs TcdHashtableInput(string command,
            bool rawCommand, bool minify, bool exactArguments)
        {
            return TcdHashtableInput(command, rawCommand, minify,
                exactArguments, false);
        }

        private static InputArgs TcdHashtableInput(string command,
            bool rawCommand, bool minify, bool exactArguments, bool localTest)
        {
            InputArgs args = new InputArgs();
            args.Cmd = command;
            args.IsRawCmd = rawCommand;
            args.Minify = minify;
            args.Test = localTest;
            if (exactArguments)
                args.ExtraArguments = new List<string>
                {
                    "--" + TypeConfuseDelegateHashtableGenerator.ExactArgvOptionName,
                };
            return args;
        }

        private static RunResult RunTcdHashtable(string formatter, InputArgs args)
        {
            return PayloadRunner.GenerateGadget(new GenerationRequest
            {
                GadgetName = TcdHashtableGadget,
                FormatterName = formatter,
                OutputFormat = "",
                InputArgs = args,
            });
        }

        private sealed class TcdHashtableHashVector
        {
            internal readonly string Text;
            internal readonly int X86;
            internal readonly int X64;

            internal TcdHashtableHashVector(string text, int x86, int x64)
            {
                Text = text;
                X86 = x86;
                X64 = x64;
            }
        }

        private sealed class TcdHashtableCaptureBinder : SerializationBinder
        {
            public override Type BindToType(string assemblyName, string typeName)
            {
                if (String.Equals(typeName, typeof(Hashtable).FullName,
                    StringComparison.Ordinal))
                    return typeof(TcdHashtableCapture);
                return Type.GetType(typeName + ", " + assemblyName, true);
            }
        }

        [Serializable]
        private sealed class TcdHashtableCapture : ISerializable
        {
            internal readonly List<string> MemberNames = new List<string>();
            internal readonly float LoadFactor;
            internal readonly int Version;
            internal readonly IComparer Comparer;
            internal readonly object HashCodeProvider;
            internal readonly int HashSize;
            internal readonly object[] Keys;
            internal readonly object[] Values;
            internal readonly object KeyComparer;

            private TcdHashtableCapture(SerializationInfo info,
                StreamingContext context)
            {
                SerializationInfoEnumerator entries = info.GetEnumerator();
                while (entries.MoveNext()) MemberNames.Add(entries.Name);
                LoadFactor = info.GetSingle("LoadFactor");
                Version = info.GetInt32("Version");
                Comparer = (IComparer)info.GetValue("Comparer", typeof(IComparer));
                HashCodeProvider = info.GetValue("HashCodeProvider", typeof(object));
                HashSize = info.GetInt32("HashSize");
                Keys = (object[])info.GetValue("Keys", typeof(object[]));
                Values = (object[])info.GetValue("Values", typeof(object[]));
                KeyComparer = info.GetValue("KeyComparer", typeof(object));
            }

            public void GetObjectData(SerializationInfo info, StreamingContext context)
            {
                throw new NotSupportedException("Capture objects are deserialization-only.");
            }
        }

        private sealed class TcdHashtableArchitectureHosts
        {
            internal string X86;
            internal string X64;
            internal string X86Config;
            internal string X64Config;
        }

        private sealed class TcdHashtableChildResult
        {
            internal int ExitCode;
            internal string Output;
        }

    }
}

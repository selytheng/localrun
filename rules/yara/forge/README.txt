Put the YARA-Forge rule set here (README step 6):

1. On a machine with internet, open https://github.com/YARAHQ/yara-forge/releases
2. Download the "core" rule package of the latest release (a .zip).
3. Extract the .yar file from the zip into THIS folder (rules\yara\forge\).
4. Create a file named VERSION.txt in this folder containing only the release
   tag shown on the release page, for example:
       20261220
   LocalRun shows this as the rule set's release date.

LocalRun compiles every .yar / .yara file in this folder at startup.
Zero rules, or a compile error, is shown as Broken.

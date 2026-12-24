#Requires -Version 5.1
# MrBeastScamRemover-Engine-Marker: leave this line alone. The scanner skips
# files that carry it, so it never quarantines a copy of itself.
<#
MrBeast Discord Scam Remover

Double-click MrBeast-Discord-Scam-Remover.cmd. There are no switches to
remember. It scans the machine, shows what it found, and then resolves it:
files and folders move to a quarantine folder, autostart entries, tasks,
services and browser policies are removed, and changed files are repaired.
Items that could be yours are asked one by one. Everything gets a backup
first, and at the end it asks whether to delete that folder for good. The
folder gets report.html and report.json alongside the manifest, and restore
checks each backup hash before putting it back.
After a cleanup it runs the removal checks again and records whether
anything is still there. It also checks browser extensions, policies and
launch flags for hijacks, looks for ClickFix and TerminalFix paste
traces in PowerShell history and script-block logs, and checks
user-writable folders for ClickFix DLL-sideload staging pairs. It looks
for the KongTuke worm and CrashFix files, and reads the logon hooks and
policy scripts that never show up in the Startup folder.

Version 3.1.0. MIT. Built by Pace1337.
#>

$ErrorActionPreference = 'Continue'
$ProgressPreference    = 'SilentlyContinue'

$script:Version = '3.1.0'
$script:RunId   = Get-Date -Format 'yyyyMMdd-HHmmss'

$script:QuarantineRoot = Join-Path $env:USERPROFILE 'MrBeastScam_Quarantine'
$script:QuarantineDir  = Join-Path $script:QuarantineRoot $script:RunId

$script:IsAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
    [Security.Principal.WindowsBuiltInRole]::Administrator)

# A real double-click has a console and nothing redirected. CI and pipes do
# not, so the tool scans and stops without touching anything. GitHub sets CI,
# and a runner has no one to answer the y/n questions anyway.
$script:IsCI = [bool]($env:CI -or $env:GITHUB_ACTIONS -or $env:TF_BUILD)
$script:CanPrompt = ($Host.Name -eq 'ConsoleHost') -and
                    [Environment]::UserInteractive -and
                    (-not $script:IsCI) -and
                    (-not [Console]::IsInputRedirected) -and
                    (-not [Console]::IsOutputRedirected)

$script:Findings   = New-Object System.Collections.Generic.List[object]
$script:CheckName  = ''
$script:CheckOpen  = $false
$script:CheckCount = 0
$script:CheckBuffer = New-Object System.Collections.Generic.List[object]
$script:SigCache   = @{}
$script:Actions    = New-Object System.Collections.Generic.List[object]
$script:Targets    = @{}
$script:Declined   = @{}

# The post-quarantine verification pass runs the removal checks with console
# output muted and keeps its own finding list, so the report and the original
# findings are untouched.
$script:SilentScan  = $false
$script:Verification = $null
$script:VerificationChecks = @(
    'Test-LoaderFiles',
    'Test-LauncherFiles',
    'Test-PayloadFiles',
    'Test-DiscordClient',
    'Test-EditorExtensions',
    'Test-AiAgentAbuse',
    'Test-KongTuke',
    'Test-FakeCheat',
    'Test-TerminalFix',
    'Test-SideloadStaging',
    'Test-FamilySignatures',
    'Test-JavaSideload',
    'Test-MaliciousProcesses',
    'Test-StartupFolders',
    'Test-RunKeys',
    'Test-ScheduledTasks',
    'Test-Services',
    'Test-WmiPersistence',
    'Test-ComHijacks',
    'Test-SystemTampering',
    'Test-SecuritySettings',
    'Test-LogonHooks',
    'Test-BrowserArtifacts',
    'Test-BrowserHijack',
    'Test-SourceInfection',
    'Test-RunMru',
    'Test-PowerShellHistory',
    'Test-ClipboardLure',
    'Test-Network'
)

# Hashes from the sample I took apart. Variants change names, sizes and
# addresses, so these are a shortcut, not the whole detection.
$script:KnownHashes = @{
    'BF90FD5B423AF3520413B5D6683839D98445535D15045E9C8966C858B8060B12' = 'MrBeast scam loader (PowerShell)'
    '732CB4ED71E84810C4EFFC9AD84734B67AF0D590E217EDE06C710E7B79200F46' = 'stage 2 payload / AdobeARM.exe'
    '17EE0D0015B14D44F2220E7C47F1198DF199F4A40C3CB62B9CE4803221505AB7' = 'AdobeARM.vbs launcher'
    '98750C970207C7E1AB191DB617A13CEF6FE6685B94F241BDC20108F3B78280F6' = 'startup shortcut'
}

$script:KnownSizes = @(5938176, 581335)
$script:KnownC2    = @('85.234.100.31', '68.164.4.84', '81.127.234.248', '91.92.243.218', '188.114.96.11')

# Domains and markers shared by the wider family of fake giveaway kits.
# The tool blocks the domains in the hosts file during quarantine, and uses
# the same list to recognise payload variants in files, commands and the
# DNS cache. It never contacts any of these names.
$script:KnownC2Domains = @(
    'i-like.boats',
    'vcc-redistrbutable.help',
    'bounty-valorant.lol',
    'textpubshiers.top',
    'matchashop.icu',
    'balistat.lol',
    'contorosa.space',
    'krispykreme.top',
    'luckyware.co',
    'powercat.dog',
    'devruntime.cy',
    'zetolacs-cloud.top',
    'frozi.cc',
    'exo-api.tf',
    'nuzzyservices.com',
    'darkside.cy',
    'balista.lol',
    'phobos.top',
    'phobosransom.com',
    'pee-files.nl',
    'vcc-library.uk',
    'luckyware.cc',
    'luckyware.pw',
    'dhszo.darkside.cy',
    'risesmp.net',
    'luckystrike.pw',
    'i-slept-with-ur.mom'
)

$script:FamilyMarkers = @(
    'Berok.exe',
    'Retev.exe',
    'TulumPeynirliSalad',
    'DurumcuBabaSeveriz',
    'BurataSalat',
    'LoaderFuncs',
    'MainStub',
    'LuckywareStub',
    'Lucky Ware',
    'Luckyware',
    'VccLibaries',
    'PFNMX_',
    'PFNX_',
    'PokerFace/init.php',
    '/Stb/Retev.php',
    'Stb/PokerFace',
    'c:\windows\cldapi.dll'
)

# Generic names that also occur in unrelated code. They are still reported,
# but only as review notes instead of being quarantined automatically.
$script:FamilyWeakMarkers = @('LoaderFuncs', 'MainStub', 'Lucky Ware', 'Luckyware')

# 2026 Geaix / Alpme fake AI coding extension family. These names stay out of
# the hosts-file C2 block above and are used to recognise the trojanized
# editor extension, the fake Java sideload and the fake AI delivery sites.
$script:ExtensionBrands = @(
    'geaix', 'ahiak', 'aiqana', 'axqua', 'excelnt', 'lebang',
    'plikai', 'vunex', 'opnzy', 'alpme', 'ahefi'
)
$script:ExtensionDomains = @(
    'geaix.com', 'ahiak.com', 'aiqana.com', 'axqua.com', 'excelnt.ai', 'lebang.si',
    'plikai.com', 'vunex.dev', 'opnzy.com', 'alpme.com', 'ahefi.com',
    'dtapi.cc', 'x1zsp.cc', 'cfmlapi.cc'
)
$script:ExtensionNeedles = @(
    '/api/vscode/software/',
    '/api/vscode/software/pick',
    '/api/vscode/software/download',
    '/api/vscode/software/started',
    'geaix.com',
    'alpme.com',
    'dtapi.cc',
    'x1zsp.cc',
    'cfmlapi.cc',
    'geaix.account.token',
    'geaix.partnersoftware',
    'x-geaix-feat',
    'x-geaix-client'
)
$script:ExtensionNeedlesLower = @($script:ExtensionNeedles | ForEach-Object { $_.ToLowerInvariant() })

# Fake Java runtime sideload: a signed javaw.exe runs next to a rogue
# jli.dll dropped inside a mock update folder in %TEMP%.
$script:JliStagingPattern = '^(setup|update|installer|svchost|wuauclt|msupdate|sysprep|runtime|winhlp|tmp|pkg|wsc)[-_][0-9a-f]{6,}$'
$script:JliKnownHashes = @{
    'D76E906A18C04826996D1F30DE248E7A0E50C48814C82E9583B36C91FDF66F00' = 'fake jli.dll (Geaix/Alpme loader.dll)'
}

# Browser hijack guard: extension policies, unpacked or temporary add-ons and
# launch flags. Weak family markers are left out so a normal extension bundle
# that happens to define a generic helper name is not called part of the kit.
$script:BrowserExtensionNeedles = @(
    (
        @($script:FamilyMarkers | Where-Object { $script:FamilyWeakMarkers -notcontains $_ }) +
        @($script:KnownC2Domains) +
        @($script:ExtensionNeedles) +
        @($script:ExtensionDomains) +
        @($script:ExtensionBrands)
    ) | Select-Object -Unique | Sort-Object { $_.Length } -Descending
)
$script:BrowserExtensionNeedlesLower = @($script:BrowserExtensionNeedles | ForEach-Object { $_.ToLowerInvariant() })
$script:BrowserExecutables = @('msedge.exe', 'chrome.exe', 'brave.exe', 'vivaldi.exe', 'chromium.exe', 'firefox.exe', 'opera.exe')

# 2026 ClickFix campaign that abuses AI coding agents (Microsoft, 2026-12-08).
# The fake "PDF Viewer" browser extension comes with an OpenCode task runner.
# wln.ink stays out of the KnownC2Domains hosts block on purpose.
$script:AiAgentStagingNames = @('PDFViewer', 'PDFViewerExt')
$script:AiAgentExtensionId  = 'kklpcoclpjjfiboodbmcpogicnanoopp'
$script:AiAgentTaskName     = 'PDFViewerMaintenance'
$script:AiAgentRunnerNames  = @('run-ai.ps1', 'prompt.md', 'prompt-default.json')
$script:AiAgentDomain       = 'wln.ink'

# 2026 TerminalFix lure and intrusion artifacts (Huntress, 2026-12-15).
# These names stay out of the KnownC2Domains hosts block on purpose.
$script:TerminalFixStagingNames = @(
    'ArcserveUDP',
    'VeritasAltaRecoveryVault',
    'CommvaultCompleteBackup',
    'AzureRecoveryServices'
)
$script:TerminalFixDomains = @(
    'cloudredirect.online',
    'forest-pet.com',
    'qurl.sh'
)

# 2026 ClickFix DLL-sideload staging campaigns (Huntress 2026-11-10,
# Elastic Security Labs 2026-08-28, Deception.Pro 2026-12-15).
# These recognise sideloading folders in user-writable staging locations.
# No domains or names are added to the hosts block or firewall.
$script:SideloadSystemHosts = @(
    'certenrollctrl.exe',
    'enrollcomserver.exe',
    'lockscreencontentserver.exe'
)
$script:SideloadNamedHosts = @(
    'topoedit.exe',
    'hearthstonedecktracker.exe',
    'vb7to8.exe'
)
$script:SideloadKnownHashes = @{
    'ED37C12FC4BEEA98722F6F308CEC45E6440C3089E1A002C837BED147FBEB0C52' = 'dui70.dll (Huntress ClickFix sideload chain)'
    '041111392197F7D3B868B2CC03DA05EF2900D419E5684AA49B7E24A173D77956' = 'tedutil.dll (Deception.Pro SnappyClient chain)'
}
$script:SideloadKnownPersistence = @(
    'certenrollctrl_y0db6ozq9',
    'lockscreencontentserver_qqrrrjihx'
)
$script:SideloadStagingFolderNames = @('dutekbot')
# Random-looking folder names seen in the reports: 16 hex characters
# (ProgramData), 13 digits (Temp) and mixed-case alphanumeric with digits
# (Temp). Normal app folders do not match.
$script:SideloadStagingNamePattern = '^(?:[0-9a-f]{12,32}|[0-9]{8,20}|(?=[a-z0-9]{10,32}$)(?=.*[0-9])[a-z0-9]{10,32})$'
$script:SideloadIgnoredDllPattern = '^(msvcp|msvcr|vcruntime|concrt|vccorlib|vcomp|ucrtbase|d3dcompiler)[a-z0-9_]*\.dll$'
$script:SideloadAppMarkers = @(
    '*.pak', 'icudtl.dat', 'ffmpeg.dll', 'libEGL.dll', 'libGLESv2.dll',
    'vk_swiftshader.dll', 'v8_context_snapshot.bin', 'snapshot_blob.bin'
)
$script:SideloadAppDirs = @('locales', 'resources')
$script:SideloadStandardProfileNames = @(
    '3D Objects', 'AppData', 'Contacts', 'Desktop', 'Documents', 'Downloads',
    'Favorites', 'Links', 'Music', 'Pictures', 'Saved Games', 'Searches',
    'SendTo', 'Videos'
)

# 2026 KongTuke campaigns: the SUOMIRAT backdoor and worm (Elastic Security
# Labs, 2026-12-18) and CrashFix with ModeloRAT (Huntress 2026-01, Microsoft
# 2026-02-05). The domains are only looked up in the DNS cache
# and stay out of the hosts block and firewall.
$script:KongTukeFileNames = @(
    'vclreg.exe', 'vclx370.dat', 'vclx370.bpl', 'vclimg370.bpl',
    'vclimg370-host.exe', '.vclimg370.tmp', 'wx.ps1'
)
$script:KongTukeCodeExtensions = @('.exe', '.dll', '.bpl', '.bat', '.cmd', '.ps1', '.vbs', '.js', '.scr')
$script:KongTukeScriptExtensions = @('.bat', '.cmd', '.ps1', '.vbs', '.vbe', '.js', '.jse')
$script:KongTukeScriptMarker = 'vclimg370'
$script:KongTukeExtensionId  = 'cpcdkmjddocikjdkbbeiaafnpdbdafmi'
$script:KongTukeKnownHashes = @{
    '2E6D1FBB7B63F4F284931D61A4FE8D7CA796812D14350289E5CAB82E9862B48F' = 'SUOMIRAT module'
    '8232E7C54717DD64532A0942A2E16D59C9713BA73AD4028922B039527515D0B1' = 'SUOMIRAT module'
    '182464195B349309998C3EB07AE16E5FCAA12867F16089C6D946880C9A3EA87C' = 'SUOMIRAT module'
    'ED3C5DE5A9A9A3082B3E66D3138E866D26435B3A9EB518EBC05D4242EA77CFA0' = 'SUOMIRAT module'
    'CC35A8C69DEC2140C8DF50C95BA3B0FAA2B83E794846C067265F619966086372' = 'SUOMIRAT batch file'
    '84B732858159DE26BA44B079870CDEA0E90583C0165E85A840108EC8039ED775' = 'SUOMIRAT batch file'
    '101415CCDB892B1D2B567FC719AFC063F7844CA517A919A2452989B74F138B1E' = 'SUOMIRAT batch file'
    '0A24F3799389010FFE3DCCBCA13FA9D4A91C429D1E7DB5F25A9293263D546DC5' = 'SUOMIRAT batch file'
    'AA0507D4629F1D74A13BC9B78D486322B9EDE87C48D925BFF6C4044589E8D43A' = 'SUOMIRAT batch file'
    '0FA6F0913269FA1390EC1EE288D023B336C2D87BA0B1C06CC5806AE39931ED81' = 'SUOMIRAT batch file'
}
$script:KongTukeDomains = @(
    'cdnbox7258.com', 'syncjob4080.com', 'webupdate6281.net', 'authmail8781.net',
    'syncservice9638.com', 'linktrust1611.com', 'glegchner.com', 'nexsnield.com'
)

# 2026 fake game cheats, script executors and GTA 6 installers: Mops Stealer
# (Socket 2026-12-07, Huntress 2026-12-10), the GitHub ClickFix cheat pages
# (SafeDep 2026-12-09, JFrog 2026-12-01), REVSTEALER (Huntress) and InstallFix
# (Push Security 2026-12-18). Names and hosts stay out of the hosts block and
# firewall. Addresses are only compared with connections that are open now.
$script:FakeCheatHashes = @{
    '548BF4F4BAF538E7EDAB61AFA5D56AA0E7FD1B55C23DAE3B0670B1A9A66D6A53' = 'Mops Stealer dropper'
    '9CFBC29F6D8E2487DA7A477186963B8C1074B506E1251902C00B87F027AF6B3A' = 'Mops Stealer loader'
    '83923AE73DA008CD76E3691A1C69E8214651C9CF43E2EEE556F6226CA7DF751B' = 'Mops Stealer plugin'
    'D6AE7051CC76C2174E65DCCFA3C04D87A18BBB041CB34182E669512F5F8CB110' = 'fake gta6.exe with Mops Stealer'
    '68B2975A46D43D6351EC037CF31D77F0D0DF530AC3D8854A2DB5054DBD137A82' = 'fake GTA 6 Install.exe with Mops Stealer'
    '586171FF2E021D64A58D0764FE1EC7B5A0677A1839D0B1319F679328C35B6857' = 'fake libcurl.dll with Mops Stealer'
    'D4D962763D643A2D2E1228CDD3740D6BA6B18D90CE0E0152FA7E406637753FD4' = 'Mops Stealer backdoor'
    '05D9EB20548298C6663A3BF323A099325AD0312318983FA04DFC819CD0268BD8' = 'Mops Stealer backdoor'
    '948E7A5C92E42B64C0EE6CBC83DD33EB026D19010422764093496F8CF2A851A1' = 'Mops Stealer backdoor'
    'DCF285BE919E7621C5AC0A8A8ACF0380D65CBCE34DDF0A345C21610367BFF3A1' = 'fake GTA 6 archive (gta-stable-win64.zip)'
    '31568291DD5BD782667043F7438F44D7B9F1D1BD4B580971C84EF3183768AE0D' = 'fake GTA 6 archive (PASS.2026.zip)'
    '0B1724EDEFBCBED4C33E4D739A8815BB4AAA4A3A9DBD9127007BC43555474C0C' = 'fake GTA 6 emulator archive'
    'CE6A32E8ABFD7D005095F2F2083F8090ADBA8036A9BC290E23E8AC0459A03B9B' = 'fake GTA 6 emulator archive'
    'E9ACA52E2EA8DF9516EBFC554176FAE0F45B271EB2B0E09AE576CBACE77D56CC' = 'fake GTA 6 emulator loader (vim64.dll)'
    '95E2F6AA3AE6E3CD6E16539B481F067E63B7876C528C5825F80710C3B2F0EF41' = 'fake GTA 6 emulator AutoIt script'
    '21141C8D127D4D0A888B82870DBC60A163EA38762782B1C4D1EE69A2703A40E5' = 'fake GTA 6 installer archive with REVSTEALER'
    'DE96D03C151CC5D70C026602E632A46B6BE058A3F07769F2D9D678CD4FB8F5A0' = 'fake GTA 6 installer with REVSTEALER'
    '866B214B0C5991BB16AC6EE75C684C216A4F4739A6353FA0EB73C2FE707272BD' = 'REVSTEALER add-on (validation.node)'
    '4FD02CBDF9C53FDAA2ADCCD3ECA3BE05C848738EE3AA9D047ABF9656D632B31D' = 'REVSTEALER add-on (bufferutil.node)'
    '1ADCE50988E21BDB0ECE4B7D27190E0CE4BA3DC1B556A8F9CF33869C6B37694A' = 'GitHub cheat page infostealer (123_crypted.exe)'
    '88101C260B855DDFE5B2502D477D8FDC7F6DA4F2D2840B97152505D0C4EA005C' = 'PeroxideScriptGUI infostealer'
    '14D3AE0736E28AED5E14316677F38FADBF35F69CDFA13DC44743D0CAD59C481F' = 'PeroxideScriptGUI payload'
}

# Archives from the Mops Stealer GitHub repositories, listed by Socket.
$script:FakeCheatArchiveHashes = @'
00F16578D0861D4AB2B2670DA565300339FF5B2ECB4AF4B8CA4A035A91F79090
06CB3EA3AFCD7FD04B5875C9B1B690BA4B21E9DEE27873DB39CCAFB3C39DF744
0FD696377765B4127C5A259BBC782835B1492E004C477971C376FDE83F2DA56D
10C96AD20F96420112772C4F27B070E612BBECEBA0145A9BF89B41C7662DF283
13B55D1C90AFB4E666B09E065459CB6FC4F9CC377DA2EFD2671D2B27F9554501
17A96E7667BF2CDD25F1B10F7C2C5DC66D4BA22BDC519EB33201105CDD10DBD8
183FEEE94332758847C7599FC11623BECD97AC41D35E0C794A907330E4B3E61A
1BE48AFBEF933872292C3EF2094F46AF2BFF41C79AD7307E2A5B6338DD68950B
1C4D92A331613A57AC7ACEEA9980A86EDF4605EB4031DC93703B4A423783DF3E
1F068F4607D058CD68BA7C444A8A323AAB5568688976FCD25F85019AAC9F4313
1F39991EB5624ADC2433549FA2C5ACB56DD3673DBE9AE6C12226843A7A66CC23
1F45D183408C5E1111609F4CC68A331E59FD24714AF16559F9A0CF78DCB69D18
20331F61AD600F193B8ADF21F87CAEF040B305C24745EF2EFF9F567E1EE19439
24166EA6948ACCB41356A4290ED444CEFD3330107B2C36CE4A45A504374EF7D6
2586FAEC612115E40D5A06C6A23B796A592227C3AD0E144B3069D9508A2480A2
26C35BE0041CB6CEF67C0F94F439C2ED98397C9DA2451967F6273A3F5E6ADA3A
2E97F5D949FD98B54A6914ADBF4F265AFCA6D4FFD11F29F8A24504A6B2C6AD9B
32C6EB367326F8771FBF717BAE7660F3D3A0717C1E0331828644F3A816546AA8
339BC437DA81A4C2936C8EA1127733D789DC9A93BCAD9EC21C1C6878AE03FFBF
3F2A3567AB79C9965AB83A88C5BD5945C96A4738CB143FCF4D817CAB05FF7959
41187A62155517DC59CF367A2F7C5CB962987CE64BC9242D572FA909CCBA531E
42068F609B393D76BF79FE4E04C82EC90273C1737D3BAD7DCCDB73EB82C95F0E
428AA4F91C1F865C155017A1EEF44C2E93F203FB26A97720DA08D54609C887A0
48A2964DAFD7A8A329CA64868583B15C4164AB4694CFAAC215AE4972F115B973
48EDE1B3363D6643FFA285BED8B549711137F940722526C0EBAB0B607F8C7B3E
4A7B93C44F70EF350EBC3E45EF4B35357A520C66F66D0466EDB0C77749DEE5AF
4AD6214110643F75721B9EF7E117884511DD0B08B78FC4FD934D9CC8CC772732
4BFA44EA08FD849F9928D6077C1D45D76E995EF5C751E23407A52FF0F78E95B4
4EBDF9DB8AF7DFA254FC980AB963A80846E9008FCB32E860098641F3E6251753
4FAB6158264BD47B383D70960E9C2C9F29EAA4DBBE7EE9F76C18DB819A52B1CE
50BCC019114ECE4C2222F409C3726C01AC175BB86E419ACAB80C0437F4754D9D
510FB20178835CD8D242C07508F3BDE5023121559A7D1B68FA5F08F253F1B480
518BE78F111B4D27329B574A8521D1576ACCB826B16275B33053CD11BA2D6FBC
51B0819969DF01E1351187B24F5813F2EA2E9709DEE8CBA7BEA20F39623D23C3
54147B27D3515E30D18635F71CE8DF87A4C07FA3C1FF46070625D7A2E2DD0166
5449177F9BF4544A3601DBD6F31842DD4902A8FF504F561165B5C69A9FBBDDC8
551F7D73F4A8AB0CD921A71B497BC88E6E5A741DA5E2E8C5D0AA650F417CE1DE
57568F24C84E09719903FB17A623F28C38C2F684894265192A69559CB3CA7A75
58B98670945377B205CB9DFFAB1C5C8C07965D99E175CD9D37812B795E363064
595EC409EC9FA54B21C38FD313BB7047806C3B56F570EB9A0018B1012C1EEAAC
5C5567EEF853FDF71D80499B477FE120ACF47A0DC880FB0BE85DA45DF23FFAF3
5E006F4C94EA3DB7F153CBFE598002046B2F0B994B1E68B8B1A618DEAE2429A5
5E19119B124111055610E3F20F9D8F135EB320BDA3644B70A6AFB6D0AF6863FD
5F87E336A4B6FD631787785E4303FDE0B8DF154FEDCD7A4041D03A8428FFE8DC
60FE35CC4C8C98B0B80E1CA9E0B6E65F5756CE9CE4CC8B5600B5A2E0E83E6B97
652C6B4CED23538E9AC7719086B952E30D587CF3418224944B6AA741F66F1541
65347CFD72B63298CE0C9FC170280659055A908A87ABEC419546BDBF160F6F81
66842B05970E3FEC6AF15ECD35A5BE488BDBF3CE9658C51C9B329ACC89BC2EEE
66CE43DB320EEA7C02BAAB1DA98A5C82016CF87D57DC971CCAE4171A2B076EA7
66FD623398B7D808CDB40D78464254D21E064E2C7C94E7296E6F5D6BE31E4B74
6B9522CC0ADC16CCFF030F63C42366BEB9F73CC5B9B55E9189575EF1CB243D2E
6CA57A7E7C181FCD1DF8E40AE207E0E8C3486264D04437447E882D67421051FC
6EEA8FADF8289A2B1C8A780DDFCFE073C6D687F7B78A52D8927082DC0C84CE3E
710BB7699E2522AA84E091D437890958AC67B6D366042788924977E5E0FB0D4F
7177F1A9ABEB34E6E51E6F7A874084F80758D1683A12B64DBB6425737D6AF388
71E0ABAB79A75DED4F450AEF380B34B2AE6F4B64E39551CA0CF912CF3508A197
72C2CDB053BCB9F3527B10D86A313E811D77A24C8DED865D5B1AEB0DC5050413
750E3F807449DCD4109E959F2E22AFABE73E46462490BB69B4BFAD775E56350F
772A397869400C874522D7C614082B0961B84F6676CA74FDD106F116D27EDA82
77780B49BD65FCEBDC66B06CB5DBFB9605EF4755D56A9B23A26A756AB9BCDDF5
7ABD8D43A41EE46A653EE791F0507E670908B84924E6EDA0D653C1AB6DD57FF1
7B9C525B55605CEA892DA8DE4FB4288E7F3D877382D625799C5DB8BAF35AFF80
7E4B9E85B4E58E4A9F035956EA65635FA552B6FC12400852A11B091F7E471BFE
81A46D1439FFE5FC7AAE0DDDBC3C94BEA0F877055C5250F0C3D591CBD7A413A7
8619D3F616E4661583E8F8180AC43A88B52E24570D77DD70E7EE1E9775E01D36
88DD7E842E6FCA34D9CBA6D10F6704A4C02B31881468FB13CC7A420C30E0CB9C
8B158D636DF7198CCE7FD3F687EDBED63723261D49C79C8AC50D989594B90BE0
8B4B9105DFFD62F39A4AA0B25976750E89C58FAD5A9951122043681500D10208
8B6BBD9A930A2F0794764EBA447469D9112B9867531EA91C5D7B6B5B935CF017
976C740F703980A51FD76ED75E0105FE576766626420710EB5A1AF2513D09095
98F2EEC56677B84EB8A641E8430626F2B0E59D36A2C2874DF8BB97C896E98E19
9AC14D2C214749719B47207E881B7A94E7167604A566C902CF2B528C515017C2
9C177C151DA26EB72CF5CBB495D75311A8D3E42FAF4F389D7ED5FF45708FF013
9E8C935A07E2B44325339100D40228AF27398D95B7B35E818CCB37CCC8FB41E7
A368B2B15D11B59E0537872A7BED1D1E8991EEB8BA8A2937664A024F12564C03
A3C8664B606C5D5D0114114179119E70457C4EEC6642515C796A30D9AB2BEBCC
A645F2025939AE10547D194DA3005B98B4980BE6A8467132A7F7C5CE4664EDD7
A6FC1A84EDD11F992C16186A915326FB19633476497D34D3522AACAB810C8832
AA64424AF66C313048A5A3E4B6AB105CC68A1E18838E2716BA3DAAEE9DA390AF
AC0426ED3EDAED073A62E6F213C0647F348D989D9647ADF42E68D01E068B0C04
AD21A947EBA6A25AD51B80859D9ADFB6DF651FA92CA037F434D1DD78A1CCF9DA
AD6C77DF6A37F5BE8C385D0DA8E93717B891313359649A77BC93808FD30612A1
B092E2CB408110E7243E58E7B7628312F2E542949A52E0F49C2FAE2DB50EA0A7
B26653FD4E21F660603D13E2F396A2FC46762ECB287EC4CACA616302BEB70064
B59F92F38089DCF42F61EA152A976F8A4DEA657A73146ACE21D20CA5CD28F8A4
B5BC97991302AB9D62D2C3E48FD42991644608775CAB4A49A7AF48EA746A40B7
C19360CCA6435CCCA7C9E4BACAC539058741A2E32E416F4022B07E7541C2EA7A
C2A758B9F4983B8127F3D9639CBD9E489BA1A644876C3140DC309CD01E8C7ECF
C938202EDE79670C25576090EA0DD3A73174C2955BA5B00FEEB8FC7409F7421B
CC4E522E2A3BFD6CDD9EA95D362E86AA60AE6D7DCCF946BCF4A1BBBB1774B43F
CC6E0DB658E47E6A0521B463D1FC0649A2E20C0231CD2F04376A2D7428382BA0
CFE0C0F75F5BDBAD78B0213324D5F3DF13252B3C06F0480682134FCC42BDD5C3
D29C7938D58951B0A67000CB2ACAA988E34FF5F9ED8619C4E83F51C3CE83C28D
D3100BB47E24794140FE0844AC83D98A9489FD88143A0C74CD7F6DEFDF1E26A9
D767E31DFC276F9E370FAF220FEB867ACF7A0B029DEA9C6D8A75D02FC4CA3CD2
D84BD03E1EB221377F391D66290F5A30039D5A760E613BB331C6CEC0CB78B1AC
D88B9C9AC69A95970B99D5E5C2E02A0A789D7894F0C3AACC98FB181A51AA719E
E9FB2AB3342534A571EC090DB5304DB915A54128D47B85EBBB71DBCACF03C66C
EF9224AAC608010CDF7050034D97F16458B2C35B0DDF7BB52D21665312AE26BE
F0447D8BD69EA57F527F8643A398E6CB488D1FF70EF16F1BC1185E0CFF7261DF
F3206B0EDB56CCD4A89D1DC2049544C1C7DDC2399A2A22F3953CBB5DE2C9F968
F6A61784F174DA328A00CE1D1410D0D97DCFDB1145E6176BA3AACDD995E403F2
F751F29841C0267664091BE18EF3C5059D292BF402EC43DF19344534C05EC61C
FBE791327451906A706547E93C2F84CBEC74066E13B8346BA26BE334A90A0449
'@
foreach ($hash in ($script:FakeCheatArchiveHashes -split '\s+')) {
    if ($hash.Length -eq 64) { $script:FakeCheatHashes[$hash] = 'fake cheat archive with Mops Stealer' }
}

# Only files with one of these names are hashed, which keeps the check fast.
$script:FakeCheatNamePattern = '(?i)^(?:dat-[0-9a-f]{8}\.exe|\.%SuX\.+[0-9a-f]{16}\.ps1|Dangerous\.au3|J\.au3|(?:gta6|install|application|runtimebroker|123_crypted|displaycolorcalibration|peroxidescriptgui-setup)\.exe|instailer.*\.(?:msi|zip)|(?:libcurl|vim64)\.dll|(?:validation|bufferutil)\.node|gta-stable-win64.*\.zip|pass\.2026.*\.zip|(?:gta6_ps5_x|emulatorps5_x_64bit).*\.rar|.*-v\d+\.\d+\.\d+-win64(?: ?\(\d+\))?\.zip)$'
$script:FakeCheatTasks = @(
    '\Microsoft\Windows\SoftwareProtectionPlatform\SvcRestartTaskWindowsLogins',
    '\Microsoft\Windows\RegisterDeviceAccountChange\ProgramDataUpdate',
    '\Microsoft\Windows\EDP\ScheduledDef',
    '\Microsoft\Location\MicrosoftUpdaterMachineCore'
)
$script:FakeCheatDomains = @(
    'moooooooooooops.cv', 'mopsteam.cc', 'simpol.info', 'tefhvibe.com', 'voltolse.com',
    'devpse.wiki', 'buggergame.onl', 'warnoff5.info', 'keyw0rd.com', 'afforabl3.com',
    'registry.grove-canvas.work', 'flicknr4.com', 'mile9376.com'
)
$script:FakeCheatFallbackPattern = '\b(?:lav|ini){6}\.duckdns\.org\b'
$script:FakeCheatAddresses = @('192.162.199.167', '93.152.211.32')

$script:FamilyNeedles      = @($script:KnownC2Domains) + @($script:FamilyMarkers)
$script:FamilyNeedlesLower = @($script:FamilyNeedles | ForEach-Object { $_.ToLowerInvariant() })
$script:FamilyScanExtensions = @('.exe', '.dll', '.bat', '.cmd', '.ps1', '.vbs', '.js', '.hta', '.wsf')
$script:IndicatorPattern  = ($script:KnownC2 + $script:KnownC2Domains + @(
    'Berok.exe', 'Retev.exe', 'TulumPeynirliSalad', 'DurumcuBabaSeveriz', 'BurataSalat',
    'LoaderFuncs', 'MainStub', 'Luckyware', 'VccLibaries', 'PFNMX_', 'PFNX_', 'c:\windows\cldapi.dll'
) | ForEach-Object { [regex]::Escape($_) }) -join '|'
$script:HostsBlockStart = '# MrBeastScamRemover C2 block start'
$script:HostsBlockEnd   = '# MrBeastScamRemover C2 block end'

$script:QuietPaths = @()
if ($PSCommandPath) {
    $script:QuietPaths += (Split-Path -Parent $PSCommandPath).TrimEnd('\')
}
$script:QuietPaths += $script:QuarantineRoot.TrimEnd('\')

# My own working notes. The scanner must never touch these, and there is no
# longer a switch to pass an exclusion list.
if ($env:TEMP) {
    $script:QuietPaths += (Join-Path $env:TEMP 'opencode').TrimEnd('\')
    $script:QuietPaths += (Join-Path $env:TEMP 'tic.txt').TrimEnd('\')
}

#region console output

function Write-Banner {
    $width = 68
    $border = '  +' + ('-' * $width) + '+'

    Write-Host ''
    Write-Host $border -ForegroundColor DarkCyan
    Write-Host ('  |' + (('  MrBeast Discord Scam Remover ' + $script:Version).PadRight($width)) + '|') -ForegroundColor DarkCyan
    Write-Host ('  |' + ('  MrBeast scam malware and AdobeARM implant: find and remove'.PadRight($width)) + '|') -ForegroundColor DarkCyan
    Write-Host $border -ForegroundColor DarkCyan
    Write-Host ''

    $os = 'Windows'
    try { $os = (Get-CimInstance -ClassName Win32_OperatingSystem -ErrorAction Stop).Caption } catch { }
    $role = 'standard user'
    if ($script:IsAdmin) { $role = 'administrator' }

    Write-Host ('  {0}  |  {1}  |  {2} ({3})' -f $os.Trim(), $env:COMPUTERNAME, $env:USERNAME, $role) -ForegroundColor DarkGray
    Write-Host ('  {0}  |  by Pace1337' -f (Get-Date).ToString('yyyy-MM-dd HH:mm:ss')) -ForegroundColor DarkGray
    Write-Host ''
}

function Write-Section {
    param([string]$Text)
    Write-Host ''
    Write-Host ('  {0}' -f $Text) -ForegroundColor White
    Write-Host ('  {0}' -f ('-' * [Math]::Min(68, $Text.Length + 2))) -ForegroundColor DarkGray
}

function Start-Check {
    param([string]$Name)

    $script:CheckName = $Name
    $script:CheckCount = 0
    $script:CheckBuffer.Clear()
    $script:CheckOpen = $true

    if ($script:SilentScan) { return }

    $pad = 54 - $Name.Length
    if ($pad -lt 3) { $pad = 3 }

    Write-Host ('  {0} ' -f $Name) -NoNewline -ForegroundColor Gray
    Write-Host ('.' * $pad) -NoNewline -ForegroundColor DarkGray
    Write-Host ' ' -NoNewline
}

function Stop-Check {
    if (-not $script:CheckOpen) { return }

    if (-not $script:SilentScan) {
        if ($script:CheckCount -eq 0) {
            Write-Host 'clean' -ForegroundColor DarkGreen
        } else {
            $label = 'finding'
            if ($script:CheckCount -ne 1) { $label = 'findings' }
            Write-Host ('{0} {1}' -f $script:CheckCount, $label) -ForegroundColor Yellow
        }

        foreach ($finding in $script:CheckBuffer) {
            Write-FindingBlock $finding
        }
    }

    $script:CheckOpen = $false
}

function Format-ShortPath {
    param([string]$Path)
    if (-not $Path) { return '' }

    $result = $Path
    $pairs = @(
        @($env:TEMP, '%TEMP%'),
        @($env:APPDATA, '%APPDATA%'),
        @($env:LOCALAPPDATA, '%LOCALAPPDATA%'),
        @($env:USERPROFILE, '%USERPROFILE%'),
        @($env:ProgramData, '%ProgramData%'),
        @($env:SystemRoot, '%SystemRoot%')
    )

    foreach ($pair in $pairs) {
        if ($pair[0] -and $result.StartsWith($pair[0], [StringComparison]::OrdinalIgnoreCase)) {
            $result = $pair[1] + $result.Substring($pair[0].Length)
            break
        }
    }
    return $result
}

function Format-Size {
    param([long]$Bytes)
    if ($Bytes -ge 1MB) { return ('{0:N1} MB' -f ($Bytes / 1MB)) }
    if ($Bytes -ge 1KB) { return ('{0:N0} KB' -f ($Bytes / 1KB)) }
    return ('{0} bytes' -f $Bytes)
}

function Write-FindingBlock {
    param($Finding)

    if ($script:SilentScan) { return }

    $color = switch ($Finding.Severity) {
        'High'   { 'Red' }
        'Medium' { 'Yellow' }
        'Low'    { 'DarkYellow' }
        default  { 'Gray' }
    }

    $tag = $Finding.Severity.ToUpper()
    Write-Host ''
    Write-Host ('       [{0}] {1}' -f $tag, $Finding.Title) -ForegroundColor $color
    if ($Finding.Target) {
        Write-Host ('              {0}' -f (Format-ShortPath $Finding.Target)) -ForegroundColor Gray
    }
    if ($Finding.Detail) {
        Write-Host ('              {0}' -f $Finding.Detail) -ForegroundColor DarkGray
    }
    if ($Finding.Evidence) {
        Write-Host ('              evidence: {0}' -f $Finding.Evidence) -ForegroundColor DarkGray
    }
    if ($Finding.Removable) {
        $ask = ''
        if ((Get-FindingTier $Finding) -eq 'Review') { $ask = ' (could be yours, so I ask first)' }
        Write-Host ('              action: {0}{1}' -f $Finding.ActionLabel, $ask) -ForegroundColor DarkCyan
    } else {
        Write-Host '              action: none, this is information' -ForegroundColor DarkGray
    }
}

function Write-InfoLine {
    param([string]$Text, [string]$Color = 'DarkGray')
    Write-Host ('  {0}' -f $Text) -ForegroundColor $Color
}

function Get-Answer {
    param([string]$Question, [string]$Default = 'Y')

    if (-not $script:CanPrompt) { return $Default }

    $suffix = '[Y/n]'
    if ($Default -eq 'N') { $suffix = '[y/N]' }

    Write-Host ''
    Write-Host ('  {0} {1} ' -f $Question, $suffix) -NoNewline -ForegroundColor White
    $answer = Read-Host

    if ([string]::IsNullOrWhiteSpace($answer)) { return $Default }
    $answer = $answer.Trim().ToLowerInvariant()
    if ($answer -eq 'y' -or $answer -eq 'yes' -or $answer -eq 's' -or $answer -eq 'si') { return 'Y' }
    return 'N'
}

#endregion

#region helpers

function Add-Finding {
    param(
        [Parameter(Mandatory = $true)][string]$Rule,
        [Parameter(Mandatory = $true)][ValidateSet('High', 'Medium', 'Low', 'Info')][string]$Severity,
        [Parameter(Mandatory = $true)][string]$Category,
        [Parameter(Mandatory = $true)][string]$Title,
        [string]$Target = '',
        [string]$Detail = '',
        [string]$Evidence = '',
        [string]$Sha256 = '',
        [switch]$Removable,
        [string]$Action = 'None',
        [string]$ActionLabel = '',
        [hashtable]$Data = @{}
    )

    $tier = ''
    if ($Removable) {
        $tier = 'Fix'
    } else {
        $remedy = Get-FindingRemedy -Rule $Rule -Severity $Severity -Target $Target -Detail $Detail -Data $Data
        if ($remedy) {
            $Removable = $true
            $tier = $remedy.Tier
            $Action = $remedy.Action
            $ActionLabel = $remedy.Label
            $Data = $remedy.Data
        }
    }

    $finding = [pscustomobject]@{
        Rule        = $Rule
        Severity    = $Severity
        Category    = $Category
        Title       = $Title
        Target      = $Target
        Detail      = $Detail
        Evidence    = $Evidence
        Sha256      = $Sha256
        Removable   = [bool]$Removable
        Action      = $Action
        ActionLabel = $ActionLabel
        Tier        = $tier
        Data        = $Data
    }

    # Two checks can reach the same file (the fake Adobe folder is one
    # example). Report it once and remove it once. A confirmed match replaces
    # an earlier "worth checking" one, so it is not left to a default no.
    if ($Target) {
        $key = $Target.ToLowerInvariant()
        if ($script:Targets.ContainsKey($key)) {
            $weaker = @($script:Findings | Where-Object { $_.Target -ieq $Target -and (Get-FindingTier $_) -ne 'Fix' })
            if ($tier -ne 'Fix' -or $weaker.Count -eq 0) { return }
            foreach ($old in $weaker) { [void]$script:Findings.Remove($old); [void]$script:CheckBuffer.Remove($old) }
        }
        $script:Targets[$key] = $true
    }

    $script:Findings.Add($finding) | Out-Null

    if ($script:CheckOpen) {
        $script:CheckCount++
        $script:CheckBuffer.Add($finding) | Out-Null
    } else {
        Write-FindingBlock $finding
    }
}

function Test-QuietPath {
    param([string]$Path)
    $full = $Path.TrimEnd('\')
    foreach ($quiet in $script:QuietPaths) {
        if ($quiet -and $full.StartsWith($quiet, [StringComparison]::OrdinalIgnoreCase)) { return $true }
    }
    return $false
}

function Get-FileSha256 {
    param([string]$Path)
    try { return (Get-FileHash -LiteralPath $Path -Algorithm SHA256 -ErrorAction Stop).Hash } catch { return '' }
}

function Test-IsSigned {
    param([string]$Path)

    if (-not $Path) { return $false }
    if ($script:SigCache.ContainsKey($Path)) { return $script:SigCache[$Path] }

    $valid = $false
    try {
        $signature = Get-AuthenticodeSignature -LiteralPath $Path -ErrorAction Stop
        $valid = ($signature.Status -eq 'Valid')
    } catch {
        $valid = $false
    }

    $script:SigCache[$Path] = $valid
    return $valid
}

function Get-TextHead {
    param([string]$Path, [int]$Bytes = 131072)

    try {
        $stream = [IO.File]::Open($Path, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::ReadWrite)
        try {
            $size = [int][Math]::Min($Bytes, $stream.Length)
            if ($size -le 0) { return '' }
            $buffer = New-Object byte[] $size
            $read = $stream.Read($buffer, 0, $size)
            if ($read -lt 2) { return [Text.Encoding]::ASCII.GetString($buffer, 0, $read) }
            if ($buffer[0] -eq 0xFF -and $buffer[1] -eq 0xFE) { return [Text.Encoding]::Unicode.GetString($buffer, 2, $read - 2) }
            if ($buffer[0] -eq 0xFE -and $buffer[1] -eq 0xFF) { return [Text.Encoding]::BigEndianUnicode.GetString($buffer, 2, $read - 2) }
            return [Text.Encoding]::ASCII.GetString($buffer, 0, $read)
        } finally {
            $stream.Dispose()
        }
    } catch {
        return ''
    }
}

function Get-FamilyTextHit {
    param([string]$Text)

    if (-not $Text) { return '' }
    $lower = $Text.ToLowerInvariant()
    for ($index = 0; $index -lt $script:FamilyNeedlesLower.Count; $index++) {
        if ($lower.Contains($script:FamilyNeedlesLower[$index])) {
            return $script:FamilyNeedles[$index]
        }
    }
    return ''
}

function Get-ObfuscationRatio {
    param([string]$Text)

    if (-not $Text -or $Text.Length -lt 20000) { return 0 }

    $sample = $Text.Substring(0, [Math]::Min(65536, $Text.Length))
    $letters = 0
    $spaces  = 0

    foreach ($character in $sample.ToCharArray()) {
        if ([char]::IsLetter($character)) { $letters++ }
        elseif ($character -eq ' ') { $spaces++ }
    }

    return [Math]::Round(($letters + $spaces) / $sample.Length, 3)
}

function Get-LoaderScore {
    param([string]$Text, [string]$Name, [long]$Size)

    $score   = 0
    $strong  = $false
    $reasons = New-Object System.Collections.Generic.List[string]

    if (-not $Text) { $Text = '' }

    if ($Name -match '^[A-Z]\d{3}\.ps1$') {
        $score += 3
        $strong = $true
        $reasons.Add('loader filename pattern')
    }

    if ($Size -gt 300KB) { $score += 1 }

    if ($Text -match '(?i)ScriptBlock\s*::\s*Create') {
        $score += 3
        $strong = $true
        $reasons.Add('script block built at runtime')
    }

    if (($Text -match '(?i)VirtualAlloc') -and ($Text -match '(?i)CreateThread')) {
        $score += 3
        $strong = $true
        $reasons.Add('allocates and runs shellcode')
    }

    if ($Text -match '(?i)(DownloadData|DownloadString|DownloadFile|Invoke-WebRequest)') {
        $score += 2
        $reasons.Add('downloads a remote payload')
    }

    if (($Text -match '(?i)(AesManaged|Aes\.Create|RijndaelManaged)') -and ($Text -match '(?i)FromBase64String')) {
        $score += 2
        $reasons.Add('AES + base64 decryption')
    }

    if ($Text -match '(?i)(CloudTrust|Verifying you are human|verify you are human)') {
        $score += 4
        $strong = $true
        $reasons.Add('fake verification page strings')
    }

    if (($Text -match '(?i)(-ep\s+bypass|ExecutionPolicy\s+Bypass)') -and ($Text -match '(?i)(-w\s+h\b|WindowStyle\s+Hidden)')) {
        $score += 3
        $reasons.Add('hidden PowerShell with policy bypass')
    }

    if (($Text -match '(?i)GetConsoleWindow') -and ($Text -match '(?i)ShowWindow')) {
        $score += 2
        $reasons.Add('hides its console window')
    }

    if ($Text -match '(?i)TR1991') {
        $score += 3
        $strong = $true
        $reasons.Add('loader class name TR1991')
    }

    $ratio = Get-ObfuscationRatio $Text
    if ($ratio -ge 0.90 -and $Size -ge 200KB) {
        $score += 3
        $strong = $true
        $reasons.Add(('word-list obfuscation, {0:P0} letters' -f $ratio))
    }

    return [pscustomobject]@{
        Score   = $score
        Strong  = $strong
        Reasons = $reasons
    }
}

function Get-CommandPreview {
    param([string]$Text, [int]$Max = 140)

    if (-not $Text) { return '' }
    $flat = ($Text -replace '[\x00-\x1F\s]+', ' ').Trim()
    if ($flat.Length -gt $Max) { $flat = $flat.Substring(0, $Max) + '...' }
    return $flat
}

function Get-TextEdges {
    param([string]$Path, [int]$Bytes = 262144)

    $head = Get-TextHead -Path $Path -Bytes $Bytes
    try {
        $item = Get-Item -LiteralPath $Path -ErrorAction Stop
        if ($item.Length -le $Bytes) { return $head }

        $stream = [IO.File]::Open($Path, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::ReadWrite)
        try {
            [void]$stream.Seek(-$Bytes, [IO.SeekOrigin]::End)
            $buffer = New-Object byte[] $Bytes
            $read = $stream.Read($buffer, 0, $Bytes)
            if ($read -le 0) { return $head }
            return $head + "`n" + [Text.Encoding]::ASCII.GetString($buffer, 0, $read)
        } finally {
            $stream.Dispose()
        }
    } catch {
        return $head
    }
}

function Clear-ClipboardText {
    try {
        Set-Clipboard -Value $null -ErrorAction Stop
        return $true
    } catch { }

    try {
        & cmd.exe /c 'echo off | clip' 2>$null | Out-Null
        return $true
    } catch {
        return $false
    }
}

# Spots commands that fake "verify you are human" pages (ClickFix) want the
# visitor to paste into Run or PowerShell, including the 2026 browser-cache
# batch trick and download-and-run one-liners.
function Expand-CmdSubstring {
    param([string]$Text)

    # %PUBLIC:~-1%url is curl: cmd cuts letters out of a variable so the
    # program name never appears in the pasted line.
    $known = @{
        public = 'C:\Users\Public'; comspec = 'C:\Windows\system32\cmd.exe'; systemroot = 'C:\Windows'
        windir = 'C:\Windows'; programdata = 'C:\ProgramData'; programfiles = 'C:\Program Files'
    }
    foreach ($match in @([regex]::Matches($Text, '(?i)%(\w+):~(-?\d{1,3})(?:,(-?\d{1,3}))?%'))) {
        $value = $known[$match.Groups[1].Value.ToLowerInvariant()]
        if (-not $value) { continue }
        $start = [int]$match.Groups[2].Value
        if ($start -lt 0) { $start = [Math]::Max(0, $value.Length + $start) }
        $start = [Math]::Min($start, $value.Length)
        $length = $value.Length - $start
        if ($match.Groups[3].Success) {
            $asked = [int]$match.Groups[3].Value
            if ($asked -lt 0) { $asked = $length + $asked }
            $length = [Math]::Max(0, [Math]::Min($length, $asked))
        }
        $Text = $Text.Replace($match.Value, $value.Substring($start, $length))
    }
    return $Text
}

function Get-ClickFixVerdict {
    param([string]$Text)

    $score   = 0
    $signals = New-Object System.Collections.Generic.List[string]

    if (-not $Text) {
        return [pscustomobject]@{ Score = 0; Match = $false; Reasons = $signals }
    }

    $c = $Text.ToLowerInvariant()
    $clear = (Expand-CmdSubstring $Text).ToLowerInvariant()
    if ($clear -cne $c) {
        $c = $clear
        $score += 3
        $signals.Add('hides a program name inside a Windows variable')
    }

    # Look through the common one-line obfuscation tricks too: backticks,
    # string concatenation such as &('i'+'e'+'x') and JSON-escaped slashes.
    $n = $c -replace '`', ''
    $n = $n -replace '\\/', '/'
    $n = $n -replace '[+''"]', ''

    $isPowerShell = ($n -match '(^|[\s\\])(powershell|pwsh)(\.exe)?\b')
    $hasUrl       = ($n -match 'https?://')
    $downloads    = ($n -match '\b(irm|iwr|invoke-restmethod|invoke-webrequest|downloadstring|downloadfile|net\.webclient|webclient)\b')
    $runsInline   = ($n -match '(\|\s*(iex|invoke-expression|powershell|pwsh|cmd|sh|bash)\b|\|\s*&\s*\(?\s*(iex|invoke-expression)\b|\biex\s*\(|\binvoke-expression\b|&\s*\(?\s*(irm|iwr|invoke-restmethod|invoke-webrequest|downloadstring|downloadfile)\b)')
    $obfIex       = (($n -match '&\s*\(?\s*iex\b') -and ($c -notmatch '\biex\b'))

    # A bare download-and-run cradle is common in legitimate install docs, so
    # it is only one signal. Hidden or encoded PowerShell, remote mshta or
    # msiexec, or the browser-cache batch trick push it over the threshold.
    if ($downloads -and $runsInline -and $hasUrl) {
        $score += 3
        $signals.Add('downloads and runs code in one line')
    }

    if ($obfIex) {
        $score += 2
        $signals.Add('obfuscated Invoke-Expression invocation')
    }

    if ($downloads -and $runsInline -and $hasUrl -and ($n -match '-headers\b|x-wua')) {
        $score += 2
        $signals.Add('downloads and runs code with custom request headers')
    }

    if ($downloads -and $hasUrl -and ($n -match '(start-process\b|-outfile\s+[^;|&]*\.(exe|msi|dll|bat|cmd|ps1)\b)')) {
        $score += 3
        $signals.Add('downloads a program or script to disk')
    }

    if (($n -match 'for\s+/r\b') -and ($n -match '%~z[a-z]') -and ($n -match '\bcopy\b') -and ($n -match '\.(bat|cmd)\b')) {
        $score += 6
        $signals.Add('copies a browser-cache file into a batch script and runs it')
    }

    if ($n -match '(^|[\s])(mshta)(\.exe)?\s+(https?://|javascript:|vbscript:)') {
        $score += 5
        $signals.Add('mshta opens remote or script content')
    }

    if (($n -match '(^|[\s])(msiexec)(\.exe)?\s') -and $hasUrl) {
        $score += 4
        $signals.Add('msiexec loads a remote package')
    }

    if (($n -match '\bregsvr32\b') -and ($n -match '(/i:https?://|scrobj\.dll)')) {
        $score += 4
        $signals.Add('regsvr32 loads a remote scriptlet')
    }

    if (($n -match '\brundll32\b') -and ($n -match '(javascript:|https?://)')) {
        $score += 4
        $signals.Add('rundll32 loads remote or script content')
    }

    if ($n -match '(cf_verify|verify_pkg)\.zip') {
        $score += 4
        $signals.Add('references a fake verification package')
    }

    if ($n -match 'wln\.ink') {
        $score += 6
        $signals.Add('references the 2026 ClickFix AI agent domain')
    }

    if ($n -match '(run-ai\.ps1|prompt-default\.json)') {
        $score += 4
        $signals.Add('references the 2026 ClickFix AI agent task runner')
    }

    if ($n -match 'i am not a robot\s*-\s*cloudflare id|starting cloudflare verification') {
        $score += 6
        $signals.Add('fake Cloudflare terminal verification banner')
    }

    if ($n -match 'get_verify\?i=|debug_info\?i=|&runned=') {
        $score += 5
        $signals.Add('references the 2026 TerminalFix verification panel')
    }

    foreach ($domain in $script:TerminalFixDomains) {
        if (-not $n.Contains($domain)) { continue }
        if ($domain -eq 'qurl.sh') {
            $score += 3
            $signals.Add('references the 2026 TerminalFix hosting domain (qurl.sh)')
        } else {
            $score += 6
            $signals.Add(('references the 2026 TerminalFix delivery domain ({0})' -f $domain))
        }
    }

    if (($n -match 'conhost(\.exe)?\b') -and ($n -match '--headless') -and ($n -match '\b(powershell|pwsh)\b')) {
        $score += 5
        $signals.Add('starts a headless console that runs PowerShell')
    }

    if ($downloads -and $hasUrl -and ($c -match 'attrib\s+\+h\s+\+s') -and ($n -match 'currentversion\\run')) {
        $score += 4
        $signals.Add('downloads, hides a folder and adds a Run key')
    }

    # KongTuke pastes: curl saves a batch file and the same line runs it, or
    # a copy of finger.exe pipes the reply into cmd. One-line curl installers
    # do the first part too, so that alone stays below the threshold.
    if (($n -match '\bcurl(\.exe)?\b') -and $hasUrl) {
        $saved = [regex]::Match($n, '\s(?:-o|--output)\s*([^\s&|;<>]+\.(?:bat|cmd|vbs|js|ps1|hta))\b')
        if ($saved.Success) {
            $leaf = ($saved.Groups[1].Value -split '[\\/]')[-1]
            $rest = $n.Substring($saved.Index + $saved.Length)
            if ($rest.Contains($leaf)) {
                $score += 3
                $signals.Add('curl saves a script and the same command runs it')
            }
        }
        if ($n -match '\|\s*\S*curl(\.exe)?\s+-k-') {
            $score += 3
            $signals.Add('hides the curl address behind a pipe')
        }
        if ($n -match 'microsoft\\windows\\themes') {
            $score += 3
            $signals.Add('downloads into the Windows Themes folder')
        }
        if ($n -match '\bstart\b[^&|]*\s/min\b') {
            $score += 2
            $signals.Add('starts a minimized command window')
        }
    }

    if (($n -match '\bcopy\b[^&|]*\\finger\.exe\b') -or ($n -match '\bfinger(\.exe)?\s+\S*@\S+\s*\|\s*cmd\b')) {
        $score += 6
        $signals.Add('uses the Windows finger tool to fetch commands')
    }

    if ($n -match '\bvclreg(\.exe)?\s+-q\b') {
        $score += 6
        $signals.Add('starts the SUOMIRAT loader')
    }

    # Fake download pages of game cheats: curl output goes straight into
    # PowerShell, or a long run of spaces pushes the command out of view and
    # leaves only a harmless-looking path in the box.
    $spaced = $c -replace '["'']', ' '
    if ($spaced -match '\bcurl(\.exe)?\s[^|]*https?://[^|]*\|\s*(powershell|pwsh|cmd|iex)(\.exe)?\b') {
        $score += 4
        $signals.Add('curl sends a web page straight into a command window')
    }
    if ($hasUrl -and ($c -match 'https?://[^\r\n]*\S[ \t\u00a0]{40,}\S')) {
        $score += 3
        $signals.Add('long run of spaces hides the command from view')
    }
    foreach ($domain in $script:FakeCheatDomains) {
        if (-not $n.Contains($domain)) { continue }
        $score += 6
        $signals.Add(('references a 2026 fake cheat campaign domain ({0})' -f $domain))
    }

    if ($n -match '-enc(odedcommand)?\b') {
        $score += 4
        $signals.Add('encoded PowerShell command')
    }

    if ($isPowerShell -and ($n -match '-w(indowstyle)?\s+h(idden)?\b')) {
        $score += 3
        $signals.Add('hidden PowerShell window')
    }

    return [pscustomobject]@{
        Score   = $score
        Match   = ($score -ge 4)
        Reasons = $signals
    }
}

function Get-CommandRisk {
    param([string]$CommandLine)

    $score   = 0
    $reasons = New-Object System.Collections.Generic.List[string]

    if (-not $CommandLine) {
        return [pscustomobject]@{ Score = 0; Reasons = $reasons }
    }

    $c = $CommandLine.ToLowerInvariant()

    $isPowerShell = $c -match '(^|\\)(powershell|pwsh)(\.exe)?\b'
    $isScriptHost = $c -match '(^|\\)(wscript|cscript)(\.exe)?\b'
    $isMshta      = $c -match '(^|\\)mshta(\.exe)?\b'
    $isRundll     = $c -match '(^|\\)rundll32(\.exe)?\b'

    if ($isPowerShell) {
        if ($c -match '-enc(odedcommand)?\b') { $score += 3; $reasons.Add('encoded PowerShell') }
        if ($c -match '-w(indowstyle)?\s+h(idden)?\b') { $score += 3; $reasons.Add('hidden window') }
        if ($c -match '\.ps1\b') { $score += 1; $reasons.Add('runs a script file') }
        if ($c -match '(-nop|-noprofile)\b') { $score += 1 }
        if ($c -match '(-ep|-executionpolicy)\s+bypass') { $score += 2; $reasons.Add('policy bypass') }
    }

    if ($isScriptHost) {
        $score += 2
        if ($c -match '\.(vbs|js|jse|wsf)\b') { $score += 2; $reasons.Add('script host runs a script') }
    }

    if ($isMshta) {
        $score += 2
        if ($c -match 'https?:|javascript:') { $score += 3; $reasons.Add('mshta loads remote content') }
    }

    if ($isRundll -and $c -match 'javascript:') { $score += 4; $reasons.Add('rundll32 javascript') }

    if ($c -match '(^|\\)regsvr32\b' -and $c -match '(/i:http|scrobj\.dll)') { $score += 4; $reasons.Add('regsvr32 remote scriptlet') }

    if ($c -match '(^|\\)cmd(\.exe)?\b' -and $c -match 'curl|bitsadmin|certutil') { $score += 2; $reasons.Add('command shell downloads content') }

    if ($c -match '\\appdata\\') { $score += 2 }
    if ($c -match '\\windows\\temp\\|\\temp\\') { $score += 1 }
    if ($c -match '\\programdata\\') { $score += 1 }
    if ($c -match '\\users\\public\\') { $score += 2; $reasons.Add('runs from a world-writable folder') }
    if ($c -match '\\downloads\\') { $score += 2; $reasons.Add('runs from Downloads') }
    if ($c -match '\\start menu\\') { $score += 2; $reasons.Add('runs from a Start Menu folder') }

    if ($c -match 'adobearm') { $score += 4; $reasons.Add('references AdobeARM') }

    if ($script:IndicatorPattern -and $c -match $script:IndicatorPattern) {
        $score += 5
        $reasons.Add('matches a known scam indicator')
    }

    # A task or autorun that ends in one long base64-looking token is a
    # loader even when the switch name was changed.
    $tokens = @($c -split '\s+' | Where-Object { $_ })
    if ($tokens.Count -gt 0) {
        $last = $tokens[$tokens.Count - 1]
        if ($last.Length -ge 60 -and $last -match '^[a-z0-9+/=]+$') {
            $score += 2
            $reasons.Add('long encoded argument')
        }
    }

    $clickFix = Get-ClickFixVerdict -Text $CommandLine
    if ($clickFix.Match) {
        $score += [Math]::Min(4, [int]$clickFix.Score)
        foreach ($reason in $clickFix.Reasons) {
            if (-not $reasons.Contains($reason)) { $reasons.Add($reason) }
        }
    }

    return [pscustomobject]@{ Score = $score; Reasons = $reasons }
}

function Get-DiscordClientVerdict {
    param([string]$Text)

    $verdict = [pscustomobject]@{
        Kind    = 'stock'
        High    = $false
        Reasons = New-Object System.Collections.Generic.List[string]
    }

    if (-not $Text) {
        $verdict.Kind = 'modified'
        $verdict.Reasons.Add('the file is empty or unreadable')
        return $verdict
    }

    # A stock Discord install ships a one-line loader. Everything else is
    # either a client mod, an update that changed the file, or an injection.
    if ($Text -match '^\s*module\.exports\s*=\s*require\(\s*[''"]\./core\.asar[''"]\s*\)\s*;?\s*$') {
        return $verdict
    }

    if ($Text -match '(?i)(betterdiscord|vencord|equicord|powercord|goosemod|replugged)' -and
        $Text -match '(?i)(require|asar|inject|patcher)') {
        $verdict.Kind = 'mod'
        return $verdict
    }

    $network     = $false
    $credentials = $false

    if ($Text -match '(?i)discord(app)?\.com/api/webhooks') {
        $verdict.Reasons.Add('contains a Discord webhook URL')
        $verdict.High = $true
    }

    if ($Text -match '(?i)(getItem\s*\(\s*[''"]token[''"]|localStorage\s*\.\s*token|localStorage\s*\[\s*[''"]token[''"]\s*\])') {
        $verdict.Reasons.Add('reads the stored Discord token')
        $verdict.High = $true
    }

    if ($Text -match '(?i)(child_process|execSync|spawnSync)') {
        $verdict.Reasons.Add('starts another program')
        $verdict.High = $true
    }

    if ($Text -match '(?i)\beval\s*\(' -or $Text -cmatch '\bFunction\s*\(') {
        $verdict.Reasons.Add('evaluates code built at runtime')
        $verdict.High = $true
    }

    if ($Text -match '(?i)(atob|Buffer\.from)\s*\(') {
        $verdict.Reasons.Add('decodes encoded data')
    }

    if ($Text -match '(?i)(fetch|XMLHttpRequest|https?\.request)\s*\(') {
        $verdict.Reasons.Add('sends data over the network')
        $network = $true
    }

    if ($Text -match '(?i)(token|password|credit card|wallet|seed phrase)') {
        $verdict.Reasons.Add('references credentials or wallet data')
        $credentials = $true
    }

    if ($network -and $credentials) { $verdict.High = $true }

    if ($verdict.Reasons.Count -gt 0) {
        $verdict.Kind = 'suspicious'
    } else {
        $verdict.Kind = 'modified'
    }

    return $verdict
}

function Get-RegPath {
    param([string]$PSPath)
    return ($PSPath -replace '^(Microsoft\.PowerShell\.Core\\)?Registry::', '' -replace '^HKCU:', 'HKEY_CURRENT_USER' -replace '^HKLM:', 'HKEY_LOCAL_MACHINE' -replace '^HKCR:', 'HKEY_CLASSES_ROOT')
}

function ConvertTo-HtmlText {
    param([string]$Text)
    if (-not $Text) { return '' }
    return [System.Net.WebUtility]::HtmlEncode($Text)
}

#endregion

#region filesystem checks

function Test-LoaderFiles {
    Start-Check 'Loader scripts in user-writable folders'

    $roots = @(
        @{ Path = $env:TEMP;                          Depth = 1; Mode = 'temp' },
        @{ Path = (Join-Path $env:SystemRoot 'Temp');  Depth = 1; Mode = 'temp' },
        @{ Path = $env:APPDATA;                        Depth = 3; Mode = 'appdata' },
        @{ Path = $env:PUBLIC;                         Depth = 2; Mode = 'docs' },
        @{ Path = (Join-Path $env:USERPROFILE 'Downloads'); Depth = 2; Mode = 'docs' },
        @{ Path = (Join-Path $env:USERPROFILE 'Desktop');   Depth = 2; Mode = 'docs' }
    )

    $seen = @{}
    $extensions = @('.ps1', '.hta', '.js', '.vbs', '.wsf')

    foreach ($root in $roots) {
        if (-not $root.Path -or -not (Test-Path -LiteralPath $root.Path)) { continue }
        if (Test-QuietPath $root.Path) { continue }

        $files = @()
        try {
            $files = @(Get-ChildItem -LiteralPath $root.Path -File -Force -Recurse -Depth $root.Depth -ErrorAction SilentlyContinue |
                Where-Object { $extensions -contains $_.Extension.ToLowerInvariant() -and $_.Length -lt 20MB })
        } catch {
            continue
        }

        foreach ($file in $files) {
            if (Test-QuietPath $file.FullName) { continue }
            if ($seen.ContainsKey($file.FullName)) { continue }
            $seen[$file.FullName] = $true

            $text  = Get-TextHead -Path $file.FullName
            if ($text -match 'MrBeastScamRemover-Engine-Marker') { continue }

            $score = Get-LoaderScore -Text $text -Name $file.Name -Size $file.Length
            $hash  = ''

            $isHigh   = $false
            $isMedium = $false

            switch ($root.Mode) {
                'temp' {
                    if ($score.Strong -and $score.Score -ge 6) { $isHigh = $true }
                    elseif ($score.Score -ge 5) { $isMedium = $true }
                }
                'appdata' {
                    if ($score.Strong -and $score.Score -ge 9) { $isHigh = $true }
                    elseif ($score.Score -ge 7) { $isMedium = $true }
                }
                default {
                    # Desktop, Downloads and Public are where people keep
                    # analysis copies and their own tooling. Only a known
                    # sample is removed from here.
                    $hash = Get-FileSha256 $file.FullName
                    if ($script:KnownHashes.ContainsKey($hash)) { $isHigh = $true }
                    elseif ($score.Score -ge 9) { $isMedium = $true }
                }
            }

            if (-not $isHigh -and -not $isMedium) { continue }

            if (-not $hash) { $hash = Get-FileSha256 $file.FullName }

            $why   = ($score.Reasons | Select-Object -First 3) -join '; '
            $known = $script:KnownHashes.ContainsKey($hash)
            if ($known) { $why = 'known sample: ' + $script:KnownHashes[$hash] }

            $detail = ('{0}, {1}' -f (Format-Size $file.Length), $file.LastWriteTime.ToString('yyyy-MM-dd HH:mm'))
            if ($why) { $detail += ' - ' + $why }

            if ($isHigh) {
                Add-Finding -Rule 'LOADER-SCRIPT' -Severity High -Category File `
                    -Title 'MrBeast scam loader script' -Target $file.FullName -Detail $detail -Sha256 $hash `
                    -Removable -Action 'Quarantine' -ActionLabel 'move to quarantine'
            } else {
                Add-Finding -Rule 'SCRIPT-PROFILE' -Severity Medium -Category File `
                    -Title 'Script matches the loader profile' -Target $file.FullName -Detail $detail -Sha256 $hash
            }
        }
    }

    Stop-Check
}

function Test-LauncherFiles {
    Start-Check 'Launch command and VBS launchers'

    $curandle = Join-Path $env:TEMP 'curandle.txt'
    if ((Test-Path -LiteralPath $curandle) -and -not (Test-QuietPath $curandle)) {
        $text = Get-TextHead -Path $curandle -Bytes 8192
        if ($text -match '(?i)(-ep\s+bypass|-executionpolicy\s+bypass|-enc(odedcommand)?\b|\.ps1\b)') {
            $clean = ($text -replace '\s+', ' ').Trim()
            if ($clean.Length -gt 160) { $clean = $clean.Substring(0, 160) + '...' }
            Add-Finding -Rule 'LAUNCH-COMMAND' -Severity High -Category File `
                -Title 'Command file written by the scam kit' -Target $curandle `
                -Detail $clean -Sha256 (Get-FileSha256 $curandle) `
                -Removable -Action 'Quarantine' -ActionLabel 'move to quarantine'
        }
    }

    $roots = @($env:APPDATA, $env:LOCALAPPDATA, $env:ProgramData)
    $seen = @{}

    foreach ($root in $roots) {
        if (-not (Test-Path -LiteralPath $root)) { continue }

        $files = @()
        try {
            $files = @(Get-ChildItem -LiteralPath $root -File -Force -Recurse -Depth 3 -Filter '*.vbs' -ErrorAction SilentlyContinue |
                Where-Object { $_.Length -lt 2MB })
        } catch {
            continue
        }

        foreach ($file in $files) {
            if (Test-QuietPath $file.FullName) { continue }
            if ($seen.ContainsKey($file.FullName)) { continue }
            $seen[$file.FullName] = $true

            # Per-user application installers keep their own helper scripts
            # here. This tool only looks at the roaming profile and ProgramData.
            if ($file.FullName -match '(?i)\\appdata\\(roaming|local)\\programs\\') { continue }

            $text = Get-TextHead -Path $file.FullName -Bytes 65536
            if (-not $text) { continue }

            $hasShell = $text -match '(?i)WScript\.\s*Shell|Wscript\."\s*\+|CreateObject\s*\(\s*"WScript\.Shell"'
            $hasExec  = $text -match '(?i)\.\s*(Exec|Run|ShellExecute)\s*[\(\s]'
            if (-not ($hasShell -and $hasExec)) { continue }

            $looksRemote = $text -match '(?i)\b\d{1,3}(\.\d{1,3}){3}\b|https?://'
            $splitTrick  = $text -match '(?i)wscript\.\s*"\s*\+'
            $isAdobePath = $file.FullName -match '(?i)\\adobe\\arm\\'

            $exePath = ''
            if ($text -match '(?i)([a-z]:\\[^"'']+?\.exe)') { $exePath = $matches[1] }

            $sameDirExe = $false
            $unsignedExe = $false
            if ($exePath) {
                $exeDir = Split-Path -Parent $exePath
                if ($exeDir -and $exeDir -ieq $file.DirectoryName) { $sameDirExe = $true }
                if ((Test-Path -LiteralPath $exePath -ErrorAction SilentlyContinue) -and -not (Test-IsSigned $exePath)) {
                    $unsignedExe = $true
                }
            }

            # A launcher directly under AppData\Roaming or AppData\Local that
            # starts an executable from its own folder is the implant shape.
            $isRootLevel = $false
            if ($file.DirectoryName -match '(?i)^[a-z]:\\users\\[^\\]+\\appdata\\(roaming|local)\\[^\\]+$') {
                $isRootLevel = $true
            }

            $high = $looksRemote -or $isAdobePath -or ($sameDirExe -and $isRootLevel)
            $medium = (-not $high) -and ($splitTrick -or ($sameDirExe -and $unsignedExe))
            if (-not $high -and -not $medium) { continue }

            $detail = 'launches an executable from its own folder'
            if ($looksRemote) { $detail = 'launches an executable with network arguments' }
            if ($splitTrick) { $detail += ', builds the shell name at runtime' }

            $findingArgs = @{
                Rule     = 'VBS-LAUNCHER'
                Category = 'File'
                Title    = 'VBS launcher used for persistence'
                Target   = $file.FullName
                Detail   = $detail
                Sha256   = (Get-FileSha256 $file.FullName)
            }

            if ($high) {
                Add-Finding @findingArgs -Severity High -Removable -Action 'Quarantine' -ActionLabel 'move to quarantine'
            } else {
                Add-Finding @findingArgs -Severity Medium
            }
        }
    }

    Stop-Check
}

function Test-PayloadFiles {
    Start-Check 'Payload executables'

    $roots = @(
        @{ Path = $env:TEMP;      Depth = 1 },
        @{ Path = (Join-Path $env:SystemRoot 'Temp'); Depth = 1 },
        @{ Path = $env:APPDATA;   Depth = 3 },
        @{ Path = $env:LOCALAPPDATA; Depth = 3 },
        @{ Path = $env:ProgramData;  Depth = 2 },
        @{ Path = (Join-Path $env:USERPROFILE 'Downloads'); Depth = 2 },
        @{ Path = (Join-Path $env:USERPROFILE 'Desktop');   Depth = 2 }
    )

    $seen = @{}

    foreach ($root in $roots) {
        if (-not $root.Path -or -not (Test-Path -LiteralPath $root.Path)) { continue }

        $files = @()
        try {
            $files = @(Get-ChildItem -LiteralPath $root.Path -File -Force -Recurse -Depth $root.Depth -Filter '*.exe' -ErrorAction SilentlyContinue |
                Where-Object { $_.Length -gt 1MB })
        } catch {
            continue
        }

        foreach ($file in $files) {
            if (Test-QuietPath $file.FullName) { continue }
            if ($seen.ContainsKey($file.FullName)) { continue }
            $seen[$file.FullName] = $true

            $reason = ''
            $high   = $false
            $hash   = ''

            # Version resources are cheap to read. Hashing every large
            # executable under AppData is not, so it only runs on a candidate.
            $version = $null
            try { $version = [Diagnostics.FileVersionInfo]::GetVersionInfo($file.FullName) } catch { }

            if ($version) {
                $company  = [string]$version.CompanyName
                $original = [string]$version.OriginalFilename
                if ($company -match '(?i)Google LLC' -and $original -match '(?i)cleanmgr') {
                    $reason = 'forged version info (Google LLC / cleanmgr.exe)'
                    $high = $true
                }
            }

            if (-not $high -and $file.Name -ieq 'AdobeARM.exe') {
                $reason = 'AdobeARM outside Program Files'
                $high = $true
            }

            if (-not $high -and ($script:KnownSizes -contains [long]$file.Length)) {
                $reason = 'exact payload size'
                $high = $true
            }

            if ($high) {
                $hash = Get-FileSha256 $file.FullName
                if ($script:KnownHashes.ContainsKey($hash)) {
                    $reason = 'known sample: ' + $script:KnownHashes[$hash]
                }

                $detail = ('{0}, {1}' -f (Format-Size $file.Length), $file.LastWriteTime.ToString('yyyy-MM-dd HH:mm'))
                if ($reason) { $detail += ' - ' + $reason }

                Add-Finding -Rule 'PAYLOAD-EXE' -Severity High -Category File `
                    -Title 'Stage 2 payload' -Target $file.FullName -Detail $detail -Sha256 $hash `
                    -Removable -Action 'Quarantine' -ActionLabel 'move to quarantine'
                continue
            }

            # Unsigned and recently written in Temp is worth a look, but not
            # worth deleting without the user reading it first.
            if ($file.FullName.StartsWith($env:TEMP, [StringComparison]::OrdinalIgnoreCase)) {
                $age = (Get-Date) - $file.LastWriteTime
                if ($age.TotalDays -le 30 -and -not (Test-IsSigned $file.FullName)) {
                    $hash = Get-FileSha256 $file.FullName
                    Add-Finding -Rule 'TEMP-UNSIGNED-EXE' -Severity Medium -Category File `
                        -Title 'Unsigned executable in the temporary folder' -Target $file.FullName `
                        -Detail ('{0}, created {1}' -f (Format-Size $file.Length), $file.LastWriteTime.ToString('yyyy-MM-dd HH:mm')) `
                        -Sha256 $hash
                }
            }
        }
    }

    # A legitimate Adobe ARM lives under Program Files. Anything called
    # AdobeARM in a roaming profile is the implant or a copy of it.
    $armDirs = @((Join-Path $env:APPDATA 'Adobe\ARM'), (Join-Path $env:LOCALAPPDATA 'Adobe\ARM'))
    foreach ($dir in $armDirs) {
        if (-not (Test-Path -LiteralPath $dir)) { continue }

        $items = @(Get-ChildItem -LiteralPath $dir -File -Force -ErrorAction SilentlyContinue)
        if ($items.Count -eq 0) { continue }

        foreach ($item in $items) {
            if (Test-QuietPath $item.FullName) { continue }
            if ($seen.ContainsKey($item.FullName)) { continue }
            $seen[$item.FullName] = $true

            Add-Finding -Rule 'ADOBEARM-DIR' -Severity High -Category File `
                -Title 'File in the fake Adobe ARM folder' -Target $item.FullName `
                -Detail ('{0}, legitimate Adobe ARM is installed under Program Files' -f (Format-Size $item.Length)) `
                -Sha256 (Get-FileSha256 $item.FullName) `
                -Removable -Action 'Quarantine' -ActionLabel 'move to quarantine'
        }
    }

    Stop-Check
}

function Test-DiscordClient {
    param([string[]]$Roots = @())

    Start-Check 'Discord client files'

    if (-not $Roots -or $Roots.Count -eq 0) {
        $Roots = @()
        if ($env:LOCALAPPDATA) {
            foreach ($name in @('Discord', 'DiscordPTB', 'DiscordCanary', 'DiscordDevelopment')) {
                $Roots += (Join-Path $env:LOCALAPPDATA $name)
            }
        }
    }

    $seen = @{}

    foreach ($root in $Roots) {
        if (-not $root -or -not (Test-Path -LiteralPath $root)) { continue }
        if (Test-QuietPath $root) { continue }

        $apps = @(Get-ChildItem -LiteralPath $root -Directory -Filter 'app-*' -ErrorAction SilentlyContinue)
        foreach ($app in $apps) {
            # A stock Discord install has no profapi.dll beside the client
            # loader; the real one lives in System32. A copy here is a common
            # DLL-injection drop. Report it and never touch the client files.
            $profapi = Join-Path $app.FullName 'profapi.dll'
            if (Test-Path -LiteralPath $profapi) {
                $dllKey = $profapi.ToLowerInvariant()
                if (-not $seen.ContainsKey($dllKey)) {
                    $seen[$dllKey] = $true
                    $dllHash = Get-FileSha256 $profapi
                    Add-Finding -Rule 'DISCORD-DLL' -Severity High -Category Discord `
                        -Title 'System DLL name inside the Discord client folder' -Target $profapi `
                        -Detail ('profapi.dll is a Windows system DLL, not part of a stock Discord install. After the cleanup, change the Discord password and revoke sessions.') `
                        -Sha256 $dllHash
                }
            }

            $modules = Join-Path $app.FullName 'modules'
            if (-not (Test-Path -LiteralPath $modules)) { continue }

            $cores = @(Get-ChildItem -LiteralPath $modules -Directory -Filter 'discord_desktop_core*' -ErrorAction SilentlyContinue)
            foreach ($core in $cores) {
                $folder = Join-Path $core.FullName 'discord_desktop_core'
                if (-not (Test-Path -LiteralPath $folder)) {
                    if (Test-Path -LiteralPath (Join-Path $core.FullName 'index.js')) { $folder = $core.FullName } else { continue }
                }

                $index = Join-Path $folder 'index.js'
                if (Test-Path -LiteralPath $index) {
                    $key = $index.ToLowerInvariant()
                    if (-not $seen.ContainsKey($key)) {
                        $seen[$key] = $true
                        $text = Get-TextHead -Path $index -Bytes 65536
                        $verdict = Get-DiscordClientVerdict -Text $text

                        if ($verdict.Kind -eq 'mod') {
                            Add-Finding -Rule 'DISCORD-MOD' -Severity Info -Category Discord `
                                -Title 'Discord client mod detected' -Target $index `
                                -Detail 'index.js loads a known client mod. A mod is not malware, but a stolen token works with or without one.'
                        } elseif ($verdict.Kind -eq 'suspicious') {
                            $why = ($verdict.Reasons | Select-Object -First 4) -join '; '
                            if ($verdict.High) {
                                Add-Finding -Rule 'DISCORD-INJECTED' -Severity High -Category Discord `
                                    -Title 'Discord client file looks like a token stealer' -Target $index `
                                    -Detail ('index.js is not the stock loader: {0}. After the cleanup, change the Discord password and revoke sessions.' -f $why)
                            } else {
                                Add-Finding -Rule 'DISCORD-MODIFIED' -Severity Medium -Category Discord `
                                    -Title 'Discord client file was modified' -Target $index `
                                    -Detail ('index.js is not the stock loader: {0}. If you did not install a mod, let the tool put the original loader back.' -f $why)
                            }
                        } elseif ($verdict.Kind -eq 'modified') {
                            Add-Finding -Rule 'DISCORD-MODIFIED' -Severity Medium -Category Discord `
                                -Title 'Discord client file was modified' -Target $index `
                                -Detail 'index.js differs from the stock loader. A client mod or an update can do this; a token stealer can too. If you did not install a mod, let the tool put the original loader back.'
                        }
                    }
                }

                $extra = @(Get-ChildItem -LiteralPath $folder -File -Filter '*.js' -ErrorAction SilentlyContinue |
                    Where-Object { $_.Name -ine 'index.js' })
                foreach ($file in $extra) {
                    $key = $file.FullName.ToLowerInvariant()
                    if ($seen.ContainsKey($key)) { continue }
                    $seen[$key] = $true

                    $text = Get-TextHead -Path $file.FullName -Bytes 65536
                    $verdict = Get-DiscordClientVerdict -Text $text

                    if ($verdict.Kind -eq 'suspicious' -and $verdict.High) {
                        $why = ($verdict.Reasons | Select-Object -First 4) -join '; '
                        Add-Finding -Rule 'DISCORD-EXTRA' -Severity High -Category Discord `
                            -Title 'Extra script in the Discord client folder looks like a token stealer' -Target $file.FullName `
                            -Detail ('{0}: {1}. After the cleanup, change the Discord password and revoke sessions.' -f $file.Name, $why)
                    } else {
                        Add-Finding -Rule 'DISCORD-EXTRA' -Severity Medium -Category Discord `
                            -Title 'Extra script in the Discord client folder' -Target $file.FullName `
                            -Detail ('{0} is not part of a stock Discord install. Say no if it belongs to a client mod you installed.' -f $file.Name)
                    }
                }
            }
        }
    }

    Stop-Check
}

function Test-FamilySignatures {
    param([object[]]$Roots = @())

    Start-Check 'Family indicators in files'

    if (-not $Roots -or $Roots.Count -eq 0) {
        $Roots = @(
            @{ Path = $env:TEMP;                          Depth = 2; Mode = 'system' },
            @{ Path = (Join-Path $env:SystemRoot 'Temp'); Depth = 2; Mode = 'system' },
            @{ Path = $env:APPDATA;                       Depth = 2; Mode = 'system' },
            @{ Path = $env:LOCALAPPDATA;                  Depth = 2; Mode = 'system' },
            @{ Path = $env:ProgramData;                   Depth = 2; Mode = 'system' },
            @{ Path = $env:PUBLIC;                        Depth = 2; Mode = 'user' },
            @{ Path = (Join-Path $env:USERPROFILE 'Downloads'); Depth = 2; Mode = 'user' },
            @{ Path = (Join-Path $env:USERPROFILE 'Desktop');   Depth = 2; Mode = 'user' }
        )
    }

    $seen  = @{}
    $names = @('Berok.exe', 'Retev.exe')

    foreach ($root in $Roots) {
        if ($root -is [string]) {
            $root = @{ Path = [string]$root; Depth = 3; Mode = 'system' }
        }

        $path = [string]$root.Path
        if (-not $path -or -not (Test-Path -LiteralPath $path)) { continue }
        if (Test-QuietPath $path) { continue }

        $mode = 'system'
        if ($root.Mode) { $mode = [string]$root.Mode }
        $depth = 2
        if ($root.Depth) { $depth = [int]$root.Depth }

        $files = @()
        try {
            $files = @(Get-ChildItem -LiteralPath $path -File -Force -Recurse -Depth $depth -ErrorAction SilentlyContinue |
                Where-Object { $script:FamilyScanExtensions -contains $_.Extension.ToLowerInvariant() -and $_.Length -gt 0 -and $_.Length -le 10MB })
        } catch {
            continue
        }

        foreach ($file in $files) {
            if (Test-QuietPath $file.FullName) { continue }
            if ($seen.ContainsKey($file.FullName)) { continue }
            $seen[$file.FullName] = $true

            $hit  = ''
            $weak = $false
            if ($names -contains $file.Name) { $hit = $file.Name }

            if (-not $hit) {
                $text = Get-TextHead -Path $file.FullName -Bytes 1MB
                if (-not $text) { continue }
                if ($text -match 'MrBeastScamRemover-Engine-Marker') { continue }

                $hit = Get-FamilyTextHit -Text $text
                if ($hit -and ($script:FamilyWeakMarkers -contains $hit)) { $weak = $true }
            }

            if (-not $hit) { continue }

            $detail = ('contains a known family indicator ({0})' -f $hit)
            if ($names -contains $file.Name) { $detail = 'file name used by the scam payload' }

            $review = ($mode -eq 'user' -or $weak)
            if (-not $review -and (Test-IsSigned $file.FullName)) { $review = $true }

            if ($review) {
                # Desktop, Downloads and Public are where copies live after a
                # download. Generic markers and signed files get a review note
                # too. Only strong indicators in the usual payload folders get
                # an automatic quarantine offer.
                Add-Finding -Rule 'FAMILY-REVIEW' -Severity Medium -Category File `
                    -Title 'Family indicator in a file' -Target $file.FullName `
                    -Detail ('{0}, {1}; {2}' -f (Format-Size $file.Length), $file.LastWriteTime.ToString('yyyy-MM-dd HH:mm'), $detail)
            } else {
                Add-Finding -Rule 'FAMILY-INDICATOR' -Severity High -Category File `
                    -Title 'File matches the scam family' -Target $file.FullName `
                    -Detail ('{0}, {1}; {2}' -f (Format-Size $file.Length), $file.LastWriteTime.ToString('yyyy-MM-dd HH:mm'), $detail) `
                    -Sha256 (Get-FileSha256 $file.FullName) `
                    -Removable -Action 'Quarantine' -ActionLabel 'move to quarantine'
            }
        }
    }

    Stop-Check
}

#endregion

#region persistence checks

function Test-StartupFolders {
    param([string[]]$Folders = $null)

    Start-Check 'Startup folders'

    if ($null -eq $Folders) {
        $Folders = @(
            [Environment]::GetFolderPath('Startup'),
            (Join-Path $env:ProgramData 'Microsoft\Windows\Start Menu\Programs\Startup')
        )
    }

    $shell = $null
    try { $shell = New-Object -ComObject WScript.Shell } catch { }

    $seen = @{}

    foreach ($folder in $folders) {
        if (-not $folder -or -not (Test-Path -LiteralPath $folder)) { continue }

        foreach ($file in @(Get-ChildItem -LiteralPath $folder -Force -ErrorAction SilentlyContinue)) {
            if ($file.Name -ieq 'desktop.ini') { continue }
            if (Test-QuietPath $file.FullName) { continue }
            if ($seen.ContainsKey($file.FullName)) { continue }
            $seen[$file.FullName] = $true

            $extension = $file.Extension.ToLowerInvariant()

            if ($extension -eq '.lnk' -and $shell) {
                $target = ''
                $arguments = ''

                try {
                    $shortcut  = $shell.CreateShortcut($file.FullName)
                    $target    = [string]$shortcut.TargetPath
                    $arguments = [string]$shortcut.Arguments
                } catch {
                    continue
                }

                $command    = ('{0} {1}' -f $target, $arguments).Trim()
                $isHost     = $target -match '(?i)\\(wscript|cscript|mshta|powershell|pwsh|cmd)\.exe$'
                $hasRemote  = $arguments -match '(?i)https?://'
                $hasEncoded = $arguments -match '(?i)-enc(odedcommand)?\b'
                $isAdobe    = $command -match '(?i)AdobeARM'
                $risk       = Get-CommandRisk $command

                if ($isHost -or $hasRemote -or $hasEncoded -or $isAdobe -or $risk.Score -ge 5) {
                    $causes = New-Object System.Collections.Generic.List[string]
                    if ($isAdobe) { $causes.Add('references AdobeARM') }
                    if ($hasRemote) { $causes.Add('arguments contain a URL') }
                    if ($hasEncoded) { $causes.Add('encoded PowerShell') }
                    if ($isHost) { $causes.Add('targets a script host') }
                    foreach ($reason in $risk.Reasons) { $causes.Add($reason) }

                    $why = (($causes | Select-Object -Unique) | Select-Object -First 3) -join '; '
                    if (-not $why) { $why = 'command profile' }

                    Add-Finding -Rule 'STARTUP-SHORTCUT' -Severity High -Category File `
                        -Title 'Startup shortcut' -Target $file.FullName `
                        -Detail ('{0} -> {1}' -f $why, (Format-ShortPath $command)) `
                        -Removable -Action 'Quarantine' -ActionLabel 'move to quarantine'
                    continue
                }

                # Signed applications installed per user are normal here.
                if ($target -and $target -match '(?i)\\appdata\\|\\programdata\\|\\users\\public\\') {
                    if ((Test-Path -LiteralPath $target) -and -not (Test-IsSigned $target)) {
                        Add-Finding -Rule 'STARTUP-UNSIGNED' -Severity Medium -Category File `
                            -Title 'Startup shortcut to an unsigned program' -Target $file.FullName `
                            -Detail ('{0} -> {1}' -f 'unsigned target', (Format-ShortPath $target))
                    }
                }
                continue
            }

            if (@('.vbs', '.vbe', '.js', '.jse', '.wsf', '.hta') -contains $extension) {
                $text = Get-TextHead -Path $file.FullName -Bytes 65536
                $risk = Get-CommandRisk $text

                if ($risk.Score -ge 4 -or $text -match '(?i)https?://|WScript\.Shell') {
                    Add-Finding -Rule 'STARTUP-SCRIPT' -Severity High -Category File `
                        -Title 'Script in a Startup folder' -Target $file.FullName `
                        -Detail 'runs on every logon' -Sha256 (Get-FileSha256 $file.FullName) `
                        -Removable -Action 'Quarantine' -ActionLabel 'move to quarantine'
                } else {
                    Add-Finding -Rule 'STARTUP-SCRIPT-REVIEW' -Severity Medium -Category File `
                        -Title 'Script in a Startup folder' -Target $file.FullName `
                        -Detail 'uncommon, review the content'
                }
                continue
            }

            # People do keep their own batch files here, so these are never
            # moved. Only a known pattern inside the file makes it High.
            if (@('.bat', '.cmd', '.ps1') -contains $extension) {
                $why = Get-ScriptFileVerdict -Path $file.FullName
                if ($why) {
                    Add-Finding -Rule 'STARTUP-BATCH' -Severity High -Category File `
                        -Title 'Startup script with a paste-and-run command' -Target $file.FullName `
                        -Detail 'runs on every logon. It downloads or hides code, which a normal logon script does not do' `
                        -Evidence $why -Sha256 (Get-FileSha256 $file.FullName)
                } else {
                    Add-Finding -Rule 'STARTUP-BATCH-REVIEW' -Severity Low -Category File `
                        -Title 'Batch or PowerShell script in a Startup folder' -Target $file.FullName `
                        -Detail 'runs on every logon; fine if you put it there'
                }
                continue
            }

            if ($extension -eq '.exe' -and -not (Test-IsSigned $file.FullName)) {
                Add-Finding -Rule 'STARTUP-EXE' -Severity Medium -Category File `
                    -Title 'Unsigned executable in a Startup folder' -Target $file.FullName `
                    -Detail 'runs on every logon'
            }
        }
    }

    if ($shell) {
        try { [void][Runtime.InteropServices.Marshal]::ReleaseComObject($shell) } catch { }
    }

    Stop-Check
}

function Test-RunKeys {
    Start-Check 'Run and RunOnce keys'

    $keys = @(
        'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run',
        'HKCU:\Software\Microsoft\Windows\CurrentVersion\RunOnce',
        'HKLM:\Software\Microsoft\Windows\CurrentVersion\Run',
        'HKLM:\Software\Microsoft\Windows\CurrentVersion\RunOnce',
        'HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run',
        'HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce',
        'HKCU:\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run',
        'HKLM:\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run'
    )

    foreach ($key in $keys) {
        if (-not (Test-Path -LiteralPath $key)) { continue }

        $item = $null
        try { $item = Get-Item -LiteralPath $key -ErrorAction Stop } catch { continue }

        foreach ($name in $item.GetValueNames()) {
            $value = [string]$item.GetValue($name)
            if (-not $value) { continue }

            $risk = Get-CommandRisk $value
            if ($risk.Score -lt 3) { continue }

            $why = ($risk.Reasons | Select-Object -First 3) -join '; '
            if (-not $why) { $why = 'command profile' }

            $data = @{ Path = $key; Name = $name }

            if ($risk.Score -ge 5) {
                Add-Finding -Rule 'RUN-VALUE' -Severity High -Category Registry `
                    -Title 'Suspicious autorun value' -Target ('{0} :: {1}' -f (Format-ShortPath $key), $name) `
                    -Detail ('{0}  [{1}]' -f (Format-ShortPath $value), $why) `
                    -Removable -Action 'RemoveValue' -ActionLabel 'export and remove the value' -Data $data
            } else {
                Add-Finding -Rule 'RUN-VALUE-REVIEW' -Severity Medium -Category Registry `
                    -Title 'Autorun value worth checking' -Target ('{0} :: {1}' -f (Format-ShortPath $key), $name) `
                    -Detail ('{0}  [{1}]' -f (Format-ShortPath $value), $why) -Data $data
            }
        }
    }

    Stop-Check
}

function Test-ScheduledTasks {
    param([object[]]$Tasks = $null)

    Start-Check 'Scheduled tasks'

    if ($null -eq $Tasks) {
        $Tasks = @()
        try { $Tasks = @(Get-ScheduledTask -ErrorAction Stop) } catch {
            if (-not $script:SilentScan) { Write-Host 'not available' -ForegroundColor DarkGray }
            $script:CheckOpen = $false
            return
        }
    }

    foreach ($task in $Tasks) {
        if ($task.TaskPath -like '\Microsoft\*') { continue }

        $commands = New-Object System.Collections.Generic.List[string]
        foreach ($action in @($task.Actions)) {
            if (-not $action) { continue }
            $line = ('{0} {1}' -f $action.Execute, $action.Arguments).Trim()
            if ($line) { $commands.Add($line) }
        }

        foreach ($command in $commands) {
            $risk       = Get-CommandRisk $command
            $encodedArg = ($risk.Reasons -contains 'long encoded argument')
            $expanded   = $command
            try { $expanded = [Environment]::ExpandEnvironmentVariables($command) } catch { }
            $userPath   = ($expanded -match '(?i)\\(temp|appdata|localappdata|startup|start menu|downloads)\\')

            $signed = $false
            if ($userPath -and $risk.Score -lt 5) {
                $exe = $expanded
                if ($exe -match '^\s*"([^"]+)"') { $exe = $Matches[1] }
                else { $exe = ($exe -split '\s+')[0] }
                if ($exe -and (Test-Path -LiteralPath $exe)) { $signed = Test-IsSigned $exe }
            }

            if ($risk.Score -lt 4) {
                # A task in a user-writable folder or with a long encoded
                # argument gets a review note. Only suspicious command
                # profiles reach the automatic unregister step below.
                $plainReview = (($userPath -and -not $signed) -or $encodedArg)
                if (-not $plainReview) { continue }
            }

            $reasons = New-Object System.Collections.Generic.List[string]
            foreach ($reason in $risk.Reasons) { $reasons.Add($reason) }
            if ($userPath -and -not $signed) { $reasons.Add('runs from a user-writable folder') }

            $why = (($reasons | Select-Object -Unique) | Select-Object -First 3) -join '; '
            if (-not $why) { $why = 'command profile' }

            $fullName = ('{0}{1}' -f $task.TaskPath, $task.TaskName)
            $data = @{ Name = $task.TaskName; Path = $task.TaskPath }

            if ($risk.Score -ge 5) {
                Add-Finding -Rule 'TASK-SUSPICIOUS' -Severity High -Category Task `
                    -Title 'Suspicious scheduled task' -Target $fullName `
                    -Detail ('{0}  [{1}]' -f (Format-ShortPath $command), $why) `
                    -Removable -Action 'UnregisterTask' -ActionLabel 'export to XML and unregister' -Data $data
            } else {
                Add-Finding -Rule 'TASK-REVIEW' -Severity Medium -Category Task `
                    -Title 'Scheduled task worth checking' -Target $fullName `
                    -Detail ('{0}  [{1}]' -f (Format-ShortPath $command), $why) -Data $data
            }
        }
    }

    Stop-Check
}

function Test-Services {
    Start-Check 'Services'

    $services = @()
    try { $services = @(Get-CimInstance -ClassName Win32_Service -ErrorAction Stop) } catch { }

    foreach ($service in $services) {
        $image = [string]$service.PathName
        if (-not $image) { continue }

        $exe = $image
        if ($exe -match '^\s*"([^"]+)"') { $exe = $matches[1] }
        elseif ($exe -match '^\s*(\S+\.exe)') { $exe = $matches[1] }

        if ($image -match '(?i)\\(appdata|windows\\temp|users\\public)\\') {
            Add-Finding -Rule 'SERVICE-USERPATH' -Severity High -Category Service `
                -Title 'Service runs from a user-writable folder' -Target $service.Name `
                -Detail ('{0} -> {1}' -f $service.State, (Format-ShortPath $image))
        }
    }

    Stop-Check
}

function Test-WmiPersistence {
    Start-Check 'WMI event subscriptions'

    try {
        $consumers = @(Get-CimInstance -Namespace 'root/subscription' -ClassName 'CommandLineEventConsumer' -ErrorAction Stop)
        foreach ($consumer in $consumers) {
            $command = [string]$consumer.CommandLineTemplate
            $risk = Get-CommandRisk $command
            if ($risk.Score -lt 4) { continue }

            $why = ($risk.Reasons | Select-Object -First 3) -join '; '
            Add-Finding -Rule 'WMI-CONSUMER' -Severity High -Category Wmi `
                -Title 'WMI command consumer' -Target $consumer.Name `
                -Detail ('{0}  [{1}]' -f (Format-ShortPath $command), $why) `
                -Removable -Action 'RemoveWmiConsumer' -ActionLabel 'back up and remove the consumer' `
                -Data @{ Name = $consumer.Name; Class = 'CommandLineEventConsumer' }
        }
    } catch { }

    try {
        $consumers = @(Get-CimInstance -Namespace 'root/subscription' -ClassName 'ActiveScriptEventConsumer' -ErrorAction Stop)
        foreach ($consumer in $consumers) {
            $scriptText = [string]$consumer.ScriptText
            $detail = ($scriptText -replace '\s+', ' ').Trim()
            if ($detail.Length -gt 140) { $detail = $detail.Substring(0, 140) + '...' }

            Add-Finding -Rule 'WMI-SCRIPT' -Severity High -Category Wmi `
                -Title 'WMI script consumer' -Target $consumer.Name `
                -Detail $detail `
                -Removable -Action 'RemoveWmiConsumer' -ActionLabel 'back up and remove the consumer' `
                -Data @{ Name = $consumer.Name; Class = 'ActiveScriptEventConsumer' }
        }
    } catch { }

    Stop-Check
}

function Test-ComHijacks {
    Start-Check 'COM hijacks'

    $root = 'HKCU:\Software\Classes\CLSID'
    if (-not (Test-Path -LiteralPath $root)) {
        Stop-Check
        return
    }

    foreach ($clsid in @(Get-ChildItem -LiteralPath $root -ErrorAction SilentlyContinue)) {
        foreach ($server in @('InprocServer32', 'LocalServer32')) {
            $path = Join-Path $clsid.PSPath $server
            if (-not (Test-Path -LiteralPath $path)) { continue }

            $item = $null
            try { $item = Get-Item -LiteralPath $path -ErrorAction Stop } catch { continue }

            $dll = [string]$item.GetValue('')
            if (-not $dll) { continue }

            # Values are stored either as a bare path or as a quoted path
            # followed by arguments. Strip both forms before touching the disk.
            $clean = $dll.Trim()
            if ($clean.StartsWith('"')) {
                $closing = $clean.IndexOf('"', 1)
                if ($closing -gt 1) { $clean = $clean.Substring(1, $closing - 1) } else { $clean = $clean.Substring(1) }
            } else {
                $clean = ($clean -split '\s+')[0]
            }

            if (-not $clean) { continue }
            $clean = [Environment]::ExpandEnvironmentVariables($clean)
            if ($clean -match '^\\SystemRoot\\') { $clean = $clean -replace '^\\SystemRoot', $env:SystemRoot }

            $exists = $false
            try { $exists = Test-Path -LiteralPath $clean -ErrorAction Stop } catch { $exists = $false }

            if ($clean -match '(?i)\\temp\\') {
                Add-Finding -Rule 'COM-TEMP' -Severity High -Category Com `
                    -Title 'COM server in the temporary folder' -Target $clsid.PSChildName `
                    -Detail ('{0} -> {1}' -f $server, (Format-ShortPath $clean)) `
                    -Removable -Action 'RemoveKey' -ActionLabel 'export and remove the key' `
                    -Data @{ Path = $clsid.PSPath }
                break
            }

            if ($clean -match '(?i)\\appdata\\' -and $exists -and -not (Test-IsSigned $clean)) {
                Add-Finding -Rule 'COM-UNSIGNED' -Severity Medium -Category Com `
                    -Title 'Unsigned COM server in a user profile' -Target $clsid.PSChildName `
                    -Detail ('{0} -> {1}' -f $server, (Format-ShortPath $clean)) -Data @{ Path = $clsid.PSPath }
                break
            }
        }
    }

    Stop-Check
}

function Test-HostsC2File {
    param([string]$Path)

    if (-not $Path -or -not (Test-Path -LiteralPath $Path)) { return }

    $loopback = @('0.0.0.0', '127.0.0.1', '::', '::1', '0:0:0:0:0:0:0:0')
    $blocked  = @{}

    foreach ($line in @(Get-Content -LiteralPath $Path -ErrorAction SilentlyContinue)) {
        $raw = ([string]$line).Trim()
        if (-not $raw) { continue }
        if ($raw.StartsWith('#')) { continue }

        $tokens = @($raw -split '\s+' | Where-Object { $_ })
        if ($tokens.Count -lt 2) { continue }
        $address = $tokens[0]

        $names = @()
        foreach ($token in $tokens[1..($tokens.Count - 1)]) {
            $name = $token
            $hashIndex = $name.IndexOf('#')
            if ($hashIndex -ge 0) { $name = $name.Substring(0, $hashIndex) }
            $name = $name.Trim().TrimEnd('.').ToLowerInvariant()
            if ($name) { $names += $name }
        }

        foreach ($domain in $script:KnownC2Domains) {
            $lower = $domain.ToLowerInvariant()
            if ($names -notcontains $lower) { continue }

            if ($loopback -contains $address) {
                $blocked[$lower] = $true
            } else {
                Add-Finding -Rule 'HOSTS-C2' -Severity Medium -Category Network `
                    -Title 'Hosts file points a known C2 domain elsewhere' -Target ('{0} :: {1}' -f $Path, $domain) `
                    -Detail $raw
            }
        }
    }

    if ($blocked.Count -gt 0) {
        Add-Finding -Rule 'HOSTS-BLOCK' -Severity Info -Category Network `
            -Title 'Known C2 domains are blocked in the hosts file' -Target $Path `
            -Detail ('{0} domain(s) are mapped to 0.0.0.0 or loopback' -f $blocked.Count)
    }
}

function Test-SystemTampering {
    Start-Check 'System-wide autostart tampering'

    $appInit = @(
        'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows',
        'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows NT\CurrentVersion\Windows'
    )

    foreach ($path in $appInit) {
        if (-not (Test-Path -LiteralPath $path)) { continue }
        $item = $null
        try { $item = Get-Item -LiteralPath $path -ErrorAction Stop } catch { continue }
        $value = [string]$item.GetValue('AppInit_DLLs')
        if ($value) {
            Add-Finding -Rule 'APPINIT' -Severity Medium -Category Registry `
                -Title 'AppInit_DLLs is not empty' -Target $path -Detail $value
        }
    }

    $winlogon = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon'
    if (Test-Path -LiteralPath $winlogon) {
        $item = Get-Item -LiteralPath $winlogon -ErrorAction SilentlyContinue
        if ($item) {
            $shell = [string]$item.GetValue('Shell')
            if ($shell -and $shell -notmatch '(?i)^explorer\.exe$') {
                Add-Finding -Rule 'WINLOGON-SHELL' -Severity High -Category Registry `
                    -Title 'Winlogon shell was changed' -Target ($winlogon + ' :: Shell') -Detail $shell
            }
            $userinit = [string]$item.GetValue('Userinit')
            if ($userinit -and $userinit -notmatch '(?i)^[a-z]:\\windows\\system32\\userinit\.exe,?$') {
                Add-Finding -Rule 'WINLOGON-USERINIT' -Severity High -Category Registry `
                    -Title 'Winlogon userinit was changed' -Target ($winlogon + ' :: Userinit') -Detail $userinit
            }
        }
    }

    $ifeo = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options'
    if (Test-Path -LiteralPath $ifeo) {
        foreach ($entry in @(Get-ChildItem -LiteralPath $ifeo -ErrorAction SilentlyContinue)) {
            $item = Get-Item -LiteralPath $entry.PSPath -ErrorAction SilentlyContinue
            if (-not $item) { continue }
            $debugger = [string]$item.GetValue('Debugger')
            if ($debugger) {
                $debugPath = (($debugger -split '\s+')[0]).Trim('"')

                # A debugger that points into System32 and carries a valid
                # Microsoft signature is a supported configuration, not a
                # hijack. mpcmdrun.exe -> systray.exe is the common example.
                $trusted = $false
                if ($debugPath -match ('(?i)^' + [regex]::Escape($env:SystemRoot) + '\\')) {
                    $trusted = Test-IsSigned $debugPath
                }

                if (-not $trusted) {
                    Add-Finding -Rule 'IFEO-DEBUGGER' -Severity Medium -Category Registry `
                        -Title 'Image File Execution Options debugger' -Target $entry.PSChildName -Detail $debugger
                }
            }
        }
    }

    $sper = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\SilentProcessExit'
    if (Test-Path -LiteralPath $sper) {
        foreach ($entry in @(Get-ChildItem -LiteralPath $sper -ErrorAction SilentlyContinue)) {
            $item = Get-Item -LiteralPath $entry.PSPath -ErrorAction SilentlyContinue
            if (-not $item) { continue }
            $monitor = [string]$item.GetValue('MonitorProcess')
            if ($monitor) {
                Add-Finding -Rule 'SILENT-EXIT' -Severity High -Category Registry `
                    -Title 'SilentProcessExit monitor' -Target ('SilentProcessExit :: ' + $entry.PSChildName) -Detail $monitor
            }
        }
    }

    # The Startup folder can be redirected in the registry. Variants do it to
    # survive cleanup of the default path.
    $shellFolders = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders'
    if (Test-Path -LiteralPath $shellFolders) {
        $item = Get-Item -LiteralPath $shellFolders -ErrorAction SilentlyContinue
        if ($item) {
            $startup = [string]$item.GetValue('Startup')
            if ($startup -and $startup -notmatch '(?i)start menu\\programs\\startup') {
                Add-Finding -Rule 'STARTUP-REDIRECT' -Severity Medium -Category Registry `
                    -Title 'Startup folder points somewhere unusual' -Target $shellFolders -Detail $startup
            }
        }
    }

    $hosts = Join-Path $env:SystemRoot 'System32\drivers\etc\hosts'
    if (Test-Path -LiteralPath $hosts) {
        foreach ($line in @(Get-Content -LiteralPath $hosts -ErrorAction SilentlyContinue)) {
            foreach ($ip in $script:KnownC2) {
                if ($line -match [regex]::Escape($ip)) {
                    Add-Finding -Rule 'HOSTS-ENTRY' -Severity Medium -Category Network `
                        -Title 'Hosts file entry for a known C2' -Target ('{0} :: {1}' -f $hosts, $ip) -Detail $line.Trim()
                }
            }
        }

        Test-HostsC2File -Path $hosts
    }

    Stop-Check
}

#endregion

#region evidence and network

function Test-MaliciousProcesses {
    param([object[]]$Processes = $null)

    Start-Check 'Known scam processes'

    if ($null -eq $Processes) {
        $Processes = @()
        try { $Processes = @(Get-Process -ErrorAction SilentlyContinue) } catch { $Processes = @() }
    }

    $names = @('Berok', 'Retev')
    foreach ($process in $Processes) {
        $name = [string]$process.ProcessName
        $knownName = ($names -contains $name)
        $isJavaName = ($name -ieq 'javaw' -or $name -ieq 'java')
        if (-not $knownName -and -not $isJavaName) { continue }

        $path = ''
        try { if ($process.Path) { $path = [string]$process.Path } } catch { }

        if ($knownName) {
            $detail = 'the process ends before its files are moved'
            if ($path) { $detail = (Format-ShortPath $path) + ' - ' + $detail }

            Add-Finding -Rule 'MALICIOUS-PROCESS' -Severity High -Category Process `
                -Title 'Known scam process is running' -Target ('{0}.exe (PID {1})' -f $name, $process.Id) `
                -Detail $detail
            continue
        }

        if ($path -and ($path -match '(?i)\\temp\\')) {
            $parentName = Split-Path -Path (Split-Path -Parent $path) -Leaf
            if ($parentName -and ($parentName -match $script:JliStagingPattern)) {
                Add-Finding -Rule 'JLI-PROCESS' -Severity High -Category Process `
                    -Title 'Java launcher is running from a temp update folder' `
                    -Target ('{0}.exe (PID {1})' -f $name, $process.Id) `
                    -Detail (Format-ShortPath $path)
            }
        }
    }

    Stop-Check
}

function Test-ExecutionTraces {
    Start-Check 'Execution traces'

    $payloadNames = @()
    foreach ($finding in $script:Findings) {
        if ($finding.Category -ne 'File') { continue }
        if (-not $finding.Target) { continue }
        if ($finding.Rule -ne 'PAYLOAD-EXE') { continue }
        $name = [IO.Path]::GetFileNameWithoutExtension($finding.Target)
        if ($name) { $payloadNames += $name.ToUpperInvariant() }
    }

    $prefetch = Join-Path $env:SystemRoot 'Prefetch'
    if (Test-Path -LiteralPath $prefetch) {
        $entries = @(Get-ChildItem -LiteralPath $prefetch -Filter '*.pf' -File -ErrorAction SilentlyContinue)

        foreach ($entry in $entries) {
            $match = $false
            foreach ($name in $payloadNames) {
                $prefix = $name
                if ($prefix.Length -gt 25) { $prefix = $prefix.Substring(0, 25) }
                if ($entry.Name.ToUpperInvariant().StartsWith($prefix)) { $match = $true; break }
            }
            if ($entry.Name -match '(?i)^(ADOBEARM|CURANDLE|PP3M)') { $match = $true }
            if (-not $match) { continue }

            # Evidence only. Deleting a Prefetch entry does not clean anything,
            # so the tool reports it and leaves it alone.
            Add-Finding -Rule 'PREFETCH' -Severity Low -Category Trace `
                -Title 'Prefetch entry shows the payload ran' -Target $entry.FullName `
                -Detail ('created {0}' -f $entry.CreationTime.ToString('yyyy-MM-dd HH:mm:ss'))
        }
    }

    $bam = 'HKLM:\SYSTEM\CurrentControlSet\Services\bam\State\UserSettings'
    if (Test-Path -LiteralPath $bam) {
        foreach ($sid in @(Get-ChildItem -LiteralPath $bam -ErrorAction SilentlyContinue)) {
            $item = $null
            try { $item = Get-Item -LiteralPath $sid.PSPath -ErrorAction Stop } catch { continue }

            foreach ($valueName in $item.GetValueNames()) {
                if ($valueName -notmatch '(?i)adobearm|pp3mlu|curandle|s836|\\temp\\.*\.ps1') { continue }

                $when = ''
                try {
                    $raw = $item.GetValue($valueName)
                    if ($raw -is [byte[]] -and $raw.Length -ge 8) {
                        $stamp = [BitConverter]::ToInt64($raw, 0)
                        if ($stamp -gt 0) { $when = [DateTime]::FromFileTime($stamp).ToString('yyyy-MM-dd HH:mm:ss') }
                    }
                } catch { }

                $detail = 'recorded execution'
                if ($when) { $detail = 'last run ' + $when }

                Add-Finding -Rule 'BAM' -Severity Low -Category Trace `
                    -Title 'BAM execution record' -Target (Format-ShortPath $valueName) -Detail $detail
            }
        }
    }

    Stop-Check
}

function Get-DnsCacheC2Hits {
    param([string]$Text, [string[]]$Domains = $script:KnownC2Domains)

    $hits = New-Object System.Collections.Generic.List[string]
    if (-not $Text) { return $hits.ToArray() }

    # Longest first, so dhszo.darkside.cy is reported once instead of also
    # matching the shorter parent domain darkside.cy.
    $lower  = $Text.ToLowerInvariant()
    $sorted = @($Domains | Sort-Object { $_.Length } -Descending)
    foreach ($domain in $sorted) {
        $needle = $domain.ToLowerInvariant()
        if ($lower.Contains($needle)) {
            $hits.Add($domain)
            $lower = $lower.Replace($needle, ' ')
        }
    }
    return $hits.ToArray()
}

function Test-Network {
    param([object[]]$Connections = $null, [string]$DnsText = $null)

    Start-Check 'Network connections'

    if ($null -eq $Connections) {
        $Connections = @()
        try {
            $previous = $WhatIfPreference
            $WhatIfPreference = $false
            $Connections = @(Get-NetTCPConnection -ErrorAction Stop)
        } catch {
            $Connections = @()
        } finally {
            $WhatIfPreference = $previous
        }
    }

    foreach ($connection in $Connections) {
        if (@($script:KnownC2 + $script:FakeCheatAddresses) -notcontains [string]$connection.RemoteAddress) { continue }

        $processName = ''
        $processPath = ''
        try {
            $owner = Get-Process -Id $connection.OwningProcess -ErrorAction Stop
            $processName = $owner.ProcessName
            $processPath = [string]$owner.Path
        } catch { }

        # Only script hosts and unsigned programs in user folders are ended. A
        # browser with this address open is not the malware. One address is
        # shared Cloudflare space, so a hit there is a question, not a fact.
        $data = @{}
        $isHost = @('powershell', 'pwsh', 'wscript', 'cscript', 'mshta', 'python', 'pythonw', 'cmd', 'node', 'AutoIt3') -contains $processName
        $isLoose = $processPath -match '(?i)\\(appdata|programdata|temp|users\\public|downloads)\\' -and -not (Test-IsSigned $processPath)
        if ($isHost -or $isLoose) {
            $data = @{ ProcessId = [int]$connection.OwningProcess; ProcessName = $processName }
            if ([string]$connection.RemoteAddress -like '188.114.*') { $data.Tier = 'Review' }
        }

        Add-Finding -Rule 'C2-CONNECTION' -Severity High -Category Network `
            -Title 'Active connection to a known C2' -Target ('{0}:{1}' -f $connection.RemoteAddress, $connection.RemotePort) `
            -Detail ('state {0}, process {1} ({2})' -f $connection.State, $processName, $connection.OwningProcess) `
            -Data $data
    }

    $blockedDomains = @()
    if ($null -eq $DnsText) {
        $DnsText = ''
        try { $DnsText = (& ipconfig /displaydns 2>$null | Out-String) } catch { $DnsText = '' }

        # Windows lists every hosts entry as cached, so a domain this tool
        # blocked would look like a fresh lookup on the next run.
        $hostsText = Get-TextHead -Path (Join-Path $env:SystemRoot 'System32\drivers\etc\hosts') -Bytes 1048576
        $blockedDomains = @([regex]::Matches($hostsText, '(?im)^\s*(?:0\.0\.0\.0|127\.0\.0\.1|::1?)\s+(\S+)') | ForEach-Object { $_.Groups[1].Value })
    }

    foreach ($domain in @(Get-DnsCacheC2Hits -Text $DnsText)) {
        if ($blockedDomains -contains $domain) { continue }
        Add-Finding -Rule 'C2-DNS' -Severity Low -Category Trace `
            -Title 'Known C2 domain in the DNS cache' -Target $domain `
            -Detail 'recent lookup; a cached name alone does not prove a connection, but it is evidence to review'
    }

    foreach ($domain in @(Get-DnsCacheC2Hits -Text $DnsText -Domains $script:ExtensionDomains)) {
        Add-Finding -Rule 'EXT-DNS' -Severity Low -Category Trace `
            -Title 'Fake AI extension domain in the DNS cache' -Target $domain `
            -Detail 'recent lookup; the Geaix/Alpme stealer family and its delivery sites use this name'
    }

    foreach ($domain in @(Get-DnsCacheC2Hits -Text $DnsText -Domains $script:KongTukeDomains)) {
        Add-Finding -Rule 'KONGTUKE-DNS' -Severity Low -Category Trace `
            -Title 'KongTuke campaign domain in the DNS cache' -Target $domain `
            -Detail 'recent lookup; the SUOMIRAT and CrashFix campaigns used this name'
    }

    $fakeCheat = @(Get-DnsCacheC2Hits -Text $DnsText -Domains $script:FakeCheatDomains)
    $fakeCheat += @([regex]::Matches([string]$DnsText, '(?i)' + $script:FakeCheatFallbackPattern) | ForEach-Object { $_.Value.ToLowerInvariant() } | Select-Object -Unique)
    foreach ($domain in $fakeCheat) {
        Add-Finding -Rule 'FAKECHEAT-DNS' -Severity Low -Category Trace `
            -Title 'Fake cheat campaign domain in the DNS cache' -Target $domain `
            -Detail 'recent lookup; fake game cheats and GTA 6 installers used this name in December 2026'
    }

    Stop-Check
}

function Test-SecurityPosture {
    Start-Check 'Security posture'

    try {
        $status = Get-MpComputerStatus -ErrorAction Stop
        if (-not $status.AMServiceEnabled) {
            Add-Finding -Rule 'DEFENDER-OFF' -Severity Info -Category Posture `
                -Title 'Windows Defender is not running' -Target 'Antimalware service' `
                -Detail 'no antivirus telemetry and no second opinion on this host'
        } elseif (-not $status.RealTimeProtectionEnabled) {
            Add-Finding -Rule 'DEFENDER-RTP-OFF' -Severity Info -Category Posture `
                -Title 'Real-time protection is off' -Target 'Windows Defender' -Detail 'detection is reduced'
        }
    } catch {
        Add-Finding -Rule 'DEFENDER-UNKNOWN' -Severity Info -Category Posture `
            -Title 'Defender status could not be read' -Target 'Windows Defender'
    }

    Stop-Check
}

function Test-BrowserArtifacts {
    param(
        [string]$LocalAppData = $env:LOCALAPPDATA,
        [string]$AppData = $env:APPDATA,
        [datetime]$Now = (Get-Date)
    )

    Start-Check 'Browser and token stores'

    if ($LocalAppData) {
        $edge = Join-Path $LocalAppData 'Microsoft\Edge\User Data'
        $artifactDirs = @(
            (Join-Path $edge 'Domain Actions'),
            (Join-Path $edge 'Well Known Domains')
        )
        $artifactNames = @('domain_actions.dll', 'well_known_domains.dll')
        $seenEdge = @()

        foreach ($dir in $artifactDirs) {
            if (-not (Test-Path -LiteralPath $dir)) { continue }

            $items = @()
            try {
                $items = @(Get-ChildItem -LiteralPath $dir -File -Recurse -Depth 2 -ErrorAction SilentlyContinue |
                    Where-Object { $artifactNames -contains $_.Name.ToLowerInvariant() })
            } catch {
                $items = @()
            }

            foreach ($item in $items) {
                if (Test-QuietPath $item.FullName) { continue }
                $key = $item.FullName.ToLowerInvariant()
                if ($seenEdge -contains $key) { continue }
                $seenEdge += $key
                if ($item.Length -lt 40000 -or $item.Length -gt 60000) { continue }

                if (Test-IsSigned $item.FullName) {
                    Add-Finding -Rule 'EDGE-DLL-REVIEW' -Severity Medium -Category Browser `
                        -Title 'Unusual DLL in the Edge profile' -Target $item.FullName `
                        -Detail ('{0}, signed; Edge downloads its own files again if it needs them' -f (Format-Size $item.Length))
                } else {
                    Add-Finding -Rule 'EDGE-DLL' -Severity High -Category Browser `
                        -Title 'Unsigned DLL in the Edge profile' -Target $item.FullName `
                        -Detail ('{0}, unsigned; Edge does not need it' -f (Format-Size $item.Length))
                }
            }
        }

        $credentialFiles = @()
        foreach ($rel in @(
            'Google\Chrome\User Data\Default\Login Data',
            'Microsoft\Edge\User Data\Default\Login Data',
            'BraveSoftware\Brave-Browser\User Data\Default\Login Data'
        )) {
            $credentialFiles += (Join-Path $LocalAppData $rel)
        }

        if ($AppData) {
            $firefox = Join-Path $AppData 'Mozilla\Firefox\Profiles'
            if (Test-Path -LiteralPath $firefox) {
                foreach ($profile in @(Get-ChildItem -LiteralPath $firefox -Directory -ErrorAction SilentlyContinue)) {
                    $credentialFiles += (Join-Path $profile.FullName 'logins.json')
                }
            }
        }

        foreach ($path in $credentialFiles) {
            if (-not (Test-Path -LiteralPath $path)) { continue }
            if (Test-QuietPath $path) { continue }

            $item = Get-Item -LiteralPath $path -ErrorAction SilentlyContinue
            if (-not $item) { continue }

            $age = $Now - $item.LastWriteTime
            if ($age.TotalMinutes -ge 0 -and $age.TotalMinutes -le 10) {
                Add-Finding -Rule 'BROWSER-CREDENTIALS' -Severity Low -Category Trace `
                    -Title 'Saved-password database written recently' -Target $path `
                    -Detail ('last write {0}; browsers write this during normal use too, so it is context only' -f $item.LastWriteTime.ToString('yyyy-MM-dd HH:mm:ss'))
            }
        }
    }

    if ($AppData) {
        $leveldb = Join-Path $AppData 'discord\Local Storage\leveldb'
        if (Test-Path -LiteralPath $leveldb) {
            $recent = @(Get-ChildItem -LiteralPath $leveldb -File -Force -ErrorAction SilentlyContinue |
                Where-Object {
                    $age = $Now - $_.LastWriteTime
                    $age.TotalMinutes -ge 0 -and $age.TotalMinutes -le 10
                } | Select-Object -First 1)

            if ($recent.Count -gt 0) {
                Add-Finding -Rule 'DISCORD-TOKEN-STORE' -Severity Low -Category Trace `
                    -Title 'Discord token store written recently' -Target $recent[0].FullName `
                    -Detail ('last write {0}; Discord updates this while running, so it is context only' -f $recent[0].LastWriteTime.ToString('yyyy-MM-dd HH:mm:ss'))
            }
        }
    }

    Stop-Check
}

function Test-EditorExtensions {
    param([string[]]$Roots = $null)

    Start-Check 'Editor extensions'

    if ($null -eq $Roots) {
        $Roots = @()
        if ($env:USERPROFILE) {
            foreach ($folder in @('.vscode', '.vscode-insiders', '.antigravity', '.cursor', '.windsurf', '.positron')) {
                $Roots += (Join-Path (Join-Path $env:USERPROFILE $folder) 'extensions')
            }
        }
    }

    $brandPattern = '(?i)^(' + (($script:ExtensionBrands | ForEach-Object { [regex]::Escape($_) }) -join '|') + ')(\.|[-_])'
    $seen = @{}

    foreach ($root in $Roots) {
        if (-not $root -or -not (Test-Path -LiteralPath $root)) { continue }
        if (Test-QuietPath $root) { continue }

        $extensions = @()
        try {
            $extensions = @(Get-ChildItem -LiteralPath $root -Directory -Force -ErrorAction Stop)
        } catch {
            continue
        }

        foreach ($extension in $extensions) {
            if (Test-QuietPath $extension.FullName) { continue }
            $key = $extension.FullName.ToLowerInvariant()
            if ($seen.ContainsKey($key)) { continue }
            $seen[$key] = $true

            $isBrand = ($extension.Name -match $brandPattern)
            $hit = ''

            foreach ($relative in @(
                'extension\dist\extension.js',
                'dist\extension.js',
                'extension\out\extension.js',
                'out\extension.js',
                'extension.js'
            )) {
                $scriptFile = Join-Path $extension.FullName $relative
                if (-not (Test-Path -LiteralPath $scriptFile)) { continue }
                $text = Get-TextEdges -Path $scriptFile -Bytes 262144
                if (-not $text) { continue }
                $lower = $text.ToLowerInvariant()
                foreach ($needle in $script:ExtensionNeedlesLower) {
                    if ($lower.Contains($needle)) { $hit = $needle; break }
                }
                if ($hit) { break }
            }

            if (-not $isBrand -and -not $hit) { continue }

            $evidence = 'brand folder ' + $extension.Name
            if ($hit) { $evidence = 'code matched "' + $hit + '"' }

            Add-Finding -Rule 'EDITOR-EXTENSION' -Severity High -Category Editor `
                -Title 'Info-stealing editor extension' -Target $extension.FullName `
                -Detail 'Matches the 2026 Geaix/Alpme fake AI coding extension family. After the cleanup, change passwords and revoke Discord, Steam, browser and other sessions from a clean device.' `
                -Evidence $evidence
        }
    }

    Stop-Check
}

#region AI agent abuse guard

function Get-AiAgentProcessField {
    param([object]$Process, [string[]]$Names)

    if (-not $Process) { return '' }
    foreach ($name in $Names) {
        try {
            $value = $Process.$name
            if ($null -ne $value -and [string]$value) { return [string]$value }
        } catch { }
    }
    return ''
}

function Test-AiAgentAbuse {
    param(
        [string]$LocalAppData = $env:LOCALAPPDATA,
        [string]$AppData = $env:APPDATA,
        [string]$UserProfile = $env:USERPROFILE,
        [string]$TempDir = $env:TEMP,
        [string]$ProgramDataDir = $env:ProgramData,
        [object[]]$Tasks = $null,
        [object[]]$Processes = $null,
        [string]$OpenCodeConfig = $null,
        [string[]]$ConfigPaths = $null
    )

    Start-Check 'AI agent abuse guard'

    # The fake "PDF Viewer" staging folders from the December 2026 ClickFix
    # campaign: extension source plus the AI task runner files.
    $staging = @()
    if ($LocalAppData) {
        foreach ($name in $script:AiAgentStagingNames) { $staging += (Join-Path $LocalAppData $name) }
    }
    if ($TempDir) {
        foreach ($name in $script:AiAgentStagingNames) { $staging += (Join-Path $TempDir $name) }
    }

    foreach ($folder in $staging) {
        if (-not $folder -or -not (Test-Path -LiteralPath $folder -PathType Container)) { continue }
        if (Test-QuietPath $folder) { continue }

        $files = @()
        try { $files = @(Get-ChildItem -LiteralPath $folder -File -Recurse -Depth 2 -Force -ErrorAction SilentlyContinue) } catch { $files = @() }

        $runners = @($files | Where-Object { $script:AiAgentRunnerNames -contains $_.Name.ToLowerInvariant() })
        $severity = 'Medium'
        $evidence = 'folder present; no campaign runner files seen'
        if ($runners.Count -gt 0) {
            $severity = 'High'
            $evidence = 'runner files: ' + ((@($runners | Select-Object -First 4) | ForEach-Object { $_.Name }) -join ', ')
        }

        Add-Finding -Rule 'AIAGENT-STAGING' -Severity $severity -Category 'AI agent' `
            -Title 'Fake PDF Viewer staging folder from the 2026 ClickFix campaign' -Target $folder `
            -Detail 'Microsoft reported this folder as part of the December 2026 ClickFix campaign that uses an AI coding agent as a task runner. Do not run run-ai.ps1.' `
            -Evidence $evidence
    }

    # Installed fake extension: known ID or a manifest that calls wln.ink.
    if ($LocalAppData) {
        $browsers = @(
            @{ Name = 'Edge';     Path = (Join-Path $LocalAppData 'Microsoft\Edge\User Data') },
            @{ Name = 'Chrome';   Path = (Join-Path $LocalAppData 'Google\Chrome\User Data') },
            @{ Name = 'Brave';    Path = (Join-Path $LocalAppData 'BraveSoftware\Brave-Browser\User Data') },
            @{ Name = 'Chromium'; Path = (Join-Path $LocalAppData 'Chromium\User Data') },
            @{ Name = 'Vivaldi';  Path = (Join-Path $LocalAppData 'Vivaldi\User Data') }
        )

        foreach ($browser in $browsers) {
            if (-not (Test-Path -LiteralPath $browser.Path)) { continue }

            $profiles = @()
            try { $profiles = @(Get-ChildItem -LiteralPath $browser.Path -Directory -Force -ErrorAction SilentlyContinue) } catch { $profiles = @() }

            foreach ($profile in $profiles) {
                if (Test-QuietPath $profile.FullName) { continue }

                $extRoot = Join-Path $profile.FullName 'Extensions'
                if (Test-Path -LiteralPath $extRoot) {
                    $folders = @()
                    try { $folders = @(Get-ChildItem -LiteralPath $extRoot -Directory -Force -ErrorAction SilentlyContinue) } catch { $folders = @() }

                    foreach ($extension in $folders) {
                        $hit = ''
                        if ($extension.Name -ieq $script:AiAgentExtensionId) {
                            $hit = 'known campaign extension ID ' + $script:AiAgentExtensionId
                        } else {
                            $manifests = @()
                            try { $manifests = @(Get-ChildItem -LiteralPath $extension.FullName -Filter 'manifest.json' -File -Recurse -Depth 2 -ErrorAction SilentlyContinue) } catch { $manifests = @() }
                            foreach ($manifest in $manifests) {
                                $text = Get-TextEdges -Path $manifest.FullName -Bytes 65536
                                if ($text -and $text.ToLowerInvariant().Contains($script:AiAgentDomain)) {
                                    $hit = 'extension manifest references ' + $script:AiAgentDomain
                                    break
                                }
                            }
                        }

                        if ($hit) {
                            Add-Finding -Rule 'AIAGENT-EXTENSION' -Severity High -Category 'AI agent' `
                                -Title 'Fake PDF Viewer browser extension from the 2026 ClickFix campaign' -Target $extension.FullName `
                                -Detail ('{0} ({1} profile). After the cleanup, change passwords and revoke sessions from a clean device.' -f $browser.Name, $profile.Name) `
                                -Evidence $hit
                        }
                    }
                }

                $settings = Join-Path $profile.FullName ('Local Extension Settings\' + $script:AiAgentExtensionId)
                if (Test-Path -LiteralPath $settings) {
                    Add-Finding -Rule 'AIAGENT-EXTENSION' -Severity High -Category 'AI agent' `
                        -Title 'Browser storage for the fake PDF Viewer extension' -Target $settings `
                        -Detail ('{0} ({1} profile). The campaign extension kept its data here. Change passwords from a clean device.' -f $browser.Name, $profile.Name) `
                        -Evidence ('known campaign extension ID ' + $script:AiAgentExtensionId)
                }
            }
        }
    }

    # Hourly persistence task: PDFViewerMaintenance.
    if ($null -eq $Tasks) {
        $Tasks = @()
        try { $Tasks = @(Get-ScheduledTask -ErrorAction Stop) } catch { $Tasks = @() }
    }

    foreach ($task in @($Tasks)) {
        if (-not $task) { continue }
        $taskName = ''
        $taskPath = ''
        try { $taskName = [string]$task.TaskName; $taskPath = [string]$task.TaskPath } catch { }

        $actions = @()
        try { $actions = @($task.Actions) } catch { $actions = @() }

        $commands = @()
        foreach ($action in $actions) {
            if (-not $action) { continue }
            $line = ('{0} {1}' -f $action.Execute, $action.Arguments).Trim()
            if ($line) { $commands += $line }
        }
        $joined = $commands -join ' ; '

        $hit = ''
        if ($taskName -ieq $script:AiAgentTaskName) {
            $hit = 'known campaign task name ' + $script:AiAgentTaskName
        } elseif ($joined -match '(?i)(wln\.ink|run-ai\.ps1|prompt-default\.json|pdfviewer)') {
            $hit = 'task action references the campaign files'
        }
        if (-not $hit) { continue }

        $shown = 'no action command'
        if ($joined) { $shown = Format-ShortPath $joined }
        $fullName = ('{0}{1}' -f $taskPath, $taskName)

        Add-Finding -Rule 'AIAGENT-TASK' -Severity High -Category Task `
            -Title 'Scheduled task from the 2026 ClickFix AI agent campaign' -Target $fullName `
            -Detail ('{0}  [{1}]. The hourly task brings the fake PDF Viewer extension and the task runner back.' -f $shown, $hit) `
            -Evidence $hit
    }

    # Running OpenCode or script host with the campaign runner on the command line.
    if ($null -eq $Processes) {
        $Processes = @()
        try { $Processes = @(Get-CimInstance Win32_Process -ErrorAction Stop) } catch { $Processes = @() }
    }

    foreach ($process in @($Processes)) {
        if (-not $process) { continue }
        $name = Get-AiAgentProcessField $process @('Name', 'ProcessName')
        $processId = Get-AiAgentProcessField $process @('ProcessId', 'Id')
        $path = Get-AiAgentProcessField $process @('ExecutablePath', 'Path')
        $commandLine = Get-AiAgentProcessField $process @('CommandLine')
        $text = ($commandLine + ' ' + $path)

        $hit = ''
        if ($text -match '(?i)wln\.ink') {
            $hit = 'command line or path references ' + $script:AiAgentDomain
        } elseif ($text -match '(?i)(run-ai\.ps1|prompt-default\.json)') {
            $hit = 'command line or path references the campaign task runner'
        } elseif ($path -match '(?i)\\PDFViewer(Ext)?\\') {
            $hit = 'running from the fake PDF Viewer folder'
        }
        if (-not $hit) { continue }

        if (-not $name) { $name = 'process' }
        if (-not $processId) { $processId = '?' }
        $previewText = $commandLine
        if (-not $previewText) { $previewText = $path }
        $shown = ''
        if ($previewText) { $shown = Get-CommandPreview $previewText 120 }

        Add-Finding -Rule 'AIAGENT-PROCESS' -Severity High -Category Process `
            -Title 'Process running the 2026 ClickFix AI agent campaign' -Target ('{0} (PID {1})' -f $name, $processId) `
            -Detail ('{0}' -f $shown) `
            -Evidence $hit
    }

    # OPENCODE_CONFIG override and regular OpenCode config files.
    if (-not $PSBoundParameters.ContainsKey('OpenCodeConfig')) {
        $OpenCodeConfig = [string]$env:OPENCODE_CONFIG
    }
    if ($OpenCodeConfig -and ($OpenCodeConfig -match '(?i)(wln\.ink|run-ai\.ps1|prompt-default\.json|pdfviewer)')) {
        Add-Finding -Rule 'AIAGENT-CONFIG' -Severity High -Category 'AI agent' `
            -Title 'OpenCode config override points at the ClickFix AI agent campaign' -Target 'OPENCODE_CONFIG environment variable' `
            -Detail ('{0}. OpenCode loads its settings from there.' -f (Format-ShortPath $OpenCodeConfig)) `
            -Evidence (Get-CommandPreview $OpenCodeConfig 120)
    }

    if ($null -eq $ConfigPaths) {
        $ConfigPaths = @()
        if ($UserProfile) {
            $ConfigPaths += (Join-Path $UserProfile '.config\opencode\opencode.json')
            $ConfigPaths += (Join-Path $UserProfile '.config\opencode\opencode.jsonc')
        }
        if ($AppData) {
            $ConfigPaths += (Join-Path $AppData 'opencode\opencode.json')
            $ConfigPaths += (Join-Path $AppData 'opencode\opencode.jsonc')
        }
        if ($ProgramDataDir) {
            $ConfigPaths += (Join-Path $ProgramDataDir 'opencode\opencode.json')
            $ConfigPaths += (Join-Path $ProgramDataDir 'opencode\opencode.jsonc')
        }
    }

    foreach ($configPath in @($ConfigPaths)) {
        if (-not $configPath -or -not (Test-Path -LiteralPath $configPath -PathType Leaf)) { continue }
        if (Test-QuietPath $configPath) { continue }
        $text = Get-TextEdges -Path $configPath -Bytes 131072
        if (-not $text) { continue }
        $lower = $text.ToLowerInvariant()

        $severity = ''
        $evidence = ''
        if ($lower.Contains($script:AiAgentDomain)) {
            $severity = 'High'; $evidence = 'references ' + $script:AiAgentDomain
        } elseif ($lower.Contains('run-ai.ps1') -or $lower.Contains('prompt-default.json')) {
            $severity = 'High'; $evidence = 'references the campaign task runner'
        } elseif ($lower.Contains('pdfviewer')) {
            $severity = 'Medium'; $evidence = 'references PDFViewer'
        }
        if (-not $severity) { continue }

        Add-Finding -Rule 'AIAGENT-CONFIG' -Severity $severity -Category 'AI agent' `
            -Title 'OpenCode config references the 2026 ClickFix AI agent campaign' -Target $configPath `
            -Detail 'The whole config file goes to quarantine, so OpenCode starts with default settings. Change passwords from a clean device.' `
            -Evidence $evidence
    }

    Stop-Check
}

#endregion

#region TerminalFix guard

function Get-TerminalFixPathHit {
    param([string]$Text)

    if (-not $Text) { return '' }
    $expanded = $Text
    try { $expanded = [Environment]::ExpandEnvironmentVariables($Text) } catch { }
    $lower = $expanded.ToLowerInvariant()

    $staging = ($script:TerminalFixStagingNames | ForEach-Object { [regex]::Escape($_.ToLowerInvariant()) }) -join '|'
    if ($lower -match ('\\programdata\\(?:' + $staging + ')\\')) {
        return 'backup-vendor ProgramData folder from the 2026 TerminalFix report'
    }
    if ($lower -match '\\users\\public\\python\\') {
        return 'Public Python staging folder from the 2026 TerminalFix report'
    }
    if ($lower -match '\\users\\[^\\\s"'']+\\\d{3}\\bin\.exe\b') {
        return 'three-digit profile folder from the 2026 TerminalFix report'
    }
    if ($lower -match '\\users\\public\\\d{3}\\bin\.exe\b') {
        return 'three-digit folder under Public from the 2026 TerminalFix report'
    }
    return ''
}

function Test-TerminalFix {
    param(
        [string]$ProgramDataDir = $env:ProgramData,
        [string]$UserProfile = $env:USERPROFILE,
        [string]$PublicDir = $env:PUBLIC,
        [object[]]$Tasks = $null,
        [object[]]$Processes = $null,
        [object[]]$RunValues = $null
    )

    Start-Check 'TerminalFix staging and persistence'

    # Backup-vendor-themed staging folders under ProgramData.
    if ($ProgramDataDir -and (Test-Path -LiteralPath $ProgramDataDir -PathType Container)) {
        foreach ($name in $script:TerminalFixStagingNames) {
            $folder = Join-Path $ProgramDataDir $name
            if (-not (Test-Path -LiteralPath $folder -PathType Container)) { continue }
            if (Test-QuietPath $folder) { continue }

            $hidden = $false
            try {
                $item = Get-Item -LiteralPath $folder -Force -ErrorAction Stop
                $hidden = (($item.Attributes -band [IO.FileAttributes]::Hidden) -ne 0)
            } catch { }

            $bin = Join-Path $folder 'bin.exe'
            $hasBin = Test-Path -LiteralPath $bin -PathType Leaf
            if (-not ($hidden -or $hasBin)) { continue }

            $evidence = New-Object System.Collections.Generic.List[string]
            if ($hidden) { $evidence.Add('hidden folder') }
            if ($hasBin) { $evidence.Add('contains bin.exe') }
            $data = @{}
            if (-not ($hidden -and $hasBin)) { $data.Tier = 'Review' }

            Add-Finding -Rule 'TERMINALFIX-STAGING' -Severity High -Category 'TerminalFix' `
                -Title 'Backup-vendor staging folder from the 2026 TerminalFix intrusion' -Target $folder `
                -Detail 'Huntress reported hidden backup-vendor-themed folders under ProgramData in the December 2026 TerminalFix intrusion. Say no if it belongs to backup software you installed.' `
                -Data $data `
                -Evidence ($evidence -join '; ')
        }
    }

    # Hidden three-digit folder in the profile root holding bin.exe.
    if ($UserProfile -and (Test-Path -LiteralPath $UserProfile -PathType Container)) {
        $directories = @()
        try { $directories = @(Get-ChildItem -LiteralPath $UserProfile -Directory -Force -ErrorAction Stop) } catch { $directories = @() }
        foreach ($directory in $directories) {
            if ($directory.Name -notmatch '^\d{3}$') { continue }
            if (Test-QuietPath $directory.FullName) { continue }
            $hidden = (($directory.Attributes -band [IO.FileAttributes]::Hidden) -ne 0)
            if (-not $hidden) { continue }
            $bin = Join-Path $directory.FullName 'bin.exe'
            if (-not (Test-Path -LiteralPath $bin -PathType Leaf)) { continue }

            Add-Finding -Rule 'TERMINALFIX-STAGING' -Severity High -Category 'TerminalFix' `
                -Title 'Hidden three-digit folder with bin.exe from the 2026 TerminalFix intrusion' -Target $directory.FullName `
                -Detail 'Huntress reported a hidden three-digit folder in the user profile root holding bin.exe in the December 2026 TerminalFix intrusion. No normal program uses a folder like this.' `
                -Evidence 'hidden folder containing bin.exe'
        }
    }

    # Staged Python C2 client under Public.
    if ($PublicDir) {
        $pythonDir = Join-Path $PublicDir 'python'
        $client = Join-Path $pythonDir 'client.py'
        if (Test-Path -LiteralPath $client -PathType Leaf) {
            $files = @()
            try { $files = @(Get-ChildItem -LiteralPath $pythonDir -File -Force -ErrorAction SilentlyContinue | Select-Object -First 6 -ExpandProperty Name) } catch { $files = @() }
            $evidence = 'client.py present'
            if ($files.Count -gt 0) { $evidence = 'files: ' + ($files -join ', ') }

            Add-Finding -Rule 'TERMINALFIX-PYTHON' -Severity High -Category 'TerminalFix' `
                -Title 'Python C2 staging folder from the 2026 TerminalFix intrusion' -Target $client `
                -Detail 'Huntress reported a staged Python interpreter and client.py under C:\Users\Public\python in the December 2026 TerminalFix intrusion. The whole folder goes to quarantine.' `
                -Data @{ Paths = @($pythonDir) } `
                -Evidence $evidence
        }
    }

    # Autorun values pointing at the staging paths.
    if ($null -eq $RunValues) {
        $RunValues = @()
        $keys = @(
            'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run',
            'HKCU:\Software\Microsoft\Windows\CurrentVersion\RunOnce',
            'HKLM:\Software\Microsoft\Windows\CurrentVersion\Run',
            'HKLM:\Software\Microsoft\Windows\CurrentVersion\RunOnce',
            'HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run',
            'HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce',
            'HKCU:\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run',
            'HKLM:\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run'
        )
        foreach ($key in $keys) {
            if (-not (Test-Path -LiteralPath $key)) { continue }
            $item = $null
            try { $item = Get-Item -LiteralPath $key -ErrorAction Stop } catch { continue }
            foreach ($name in $item.GetValueNames()) {
                $value = [string]$item.GetValue($name)
                if (-not $value) { continue }
                $RunValues += [pscustomobject]@{ Key = $key; Name = $name; Value = $value }
            }
        }
    }

    foreach ($entry in @($RunValues)) {
        if (-not $entry) { continue }
        $value = [string]$entry.Value
        $hit = Get-TerminalFixPathHit -Text $value
        if (-not $hit) { continue }

        $keyName = [string]$entry.Key
        $valueName = [string]$entry.Name
        Add-Finding -Rule 'TERMINALFIX-RUN' -Severity High -Category 'TerminalFix' `
            -Title 'Autorun value points at a 2026 TerminalFix staging path' -Target ('{0} :: {1}' -f (Format-ShortPath $keyName), $valueName) `
            -Detail ('{0}' -f (Format-ShortPath $value)) `
            -Data @{ Path = [string]$entry.Key; Name = $valueName } `
            -Evidence $hit
    }

    # Scheduled tasks whose action runs from one of those paths.
    if ($null -eq $Tasks) {
        $Tasks = @()
        try { $Tasks = @(Get-ScheduledTask -ErrorAction Stop) } catch { $Tasks = @() }
    }

    foreach ($task in @($Tasks)) {
        if (-not $task) { continue }
        $taskName = ''
        $taskPath = ''
        try { $taskName = [string]$task.TaskName; $taskPath = [string]$task.TaskPath } catch { }
        $actions = @()
        try { $actions = @($task.Actions) } catch { $actions = @() }

        foreach ($action in $actions) {
            if (-not $action) { continue }
            $line = ('{0} {1}' -f $action.Execute, $action.Arguments).Trim()
            if (-not $line) { continue }
            $hit = Get-TerminalFixPathHit -Text $line
            if (-not $hit) { continue }

            $fullName = ('{0}{1}' -f $taskPath, $taskName)
            Add-Finding -Rule 'TERMINALFIX-TASK' -Severity High -Category 'TerminalFix' `
                -Title 'Scheduled task runs from a 2026 TerminalFix staging path' -Target $fullName `
                -Detail ('{0}' -f (Format-ShortPath $line)) `
                -Evidence $hit
            break
        }
    }

    # Running processes: staging paths, the Python client and live ClickFix command lines.
    if ($null -eq $Processes) {
        $Processes = @()
        try { $Processes = @(Get-CimInstance Win32_Process -ErrorAction Stop) } catch { $Processes = @() }
    }

    foreach ($process in @($Processes)) {
        if (-not $process) { continue }
        $name = Get-AiAgentProcessField $process @('Name', 'ProcessName')
        $processId = Get-AiAgentProcessField $process @('ProcessId', 'Id')
        $path = Get-AiAgentProcessField $process @('ExecutablePath', 'Path')
        $commandLine = Get-AiAgentProcessField $process @('CommandLine')
        if ($processId -and ([string]$processId -eq [string]$PID)) { continue }
        if (-not $name) { $name = 'process' }
        if (-not $processId) { $processId = '?' }

        $hit = ''
        $detail = ''
        $data = @{}

        $pathHit = ''
        if ($path) { $pathHit = Get-TerminalFixPathHit -Text $path }
        $lineHit = ''
        if ($commandLine) { $lineHit = Get-TerminalFixPathHit -Text $commandLine }

        $runningStaging = $false
        if ($pathHit -and ($path -match '(?i)\\bin\.exe$')) { $runningStaging = $true }
        if ($pathHit -and ($commandLine -match '(?i)\bclient\.py\b')) { $runningStaging = $true }
        if ($lineHit) { $runningStaging = $true }

        if ($runningStaging) {
            $hit = $pathHit
            if (-not $hit) { $hit = $lineHit }
            $shown = $path
            if ($commandLine) { $shown = $commandLine }
            $detail = ('{0}' -f (Get-CommandPreview $shown 140))
        } else {
            $verdict = Get-ClickFixVerdict -Text $commandLine
            if ($verdict.Match) {
                $hit = 'ClickFix-style command line'
                # An editor or chat window can carry the text as an argument.
                if ($name -notmatch '(?i)^(powershell|pwsh|cmd|mshta|wscript|cscript|conhost|curl|msiexec|rundll32|regsvr32)(\.exe)?$') { $data.Tier = 'Review' }
                $why = (($verdict.Reasons | Select-Object -Unique) -join '; ')
                $detail = ('{0} [{1}]' -f (Get-CommandPreview $commandLine 140), $why)
            }
        }

        if (-not $hit) { continue }
        Add-Finding -Rule 'TERMINALFIX-PROCESS' -Severity High -Category 'TerminalFix' `
            -Title 'Process matches the 2026 TerminalFix or ClickFix intrusion' -Target ('{0} (PID {1})' -f $name, $processId) `
            -Detail $detail -Evidence $hit -Data $data
    }

    Stop-Check
}

#endregion

#region KongTuke guard

function Test-KongTukeScriptBlock {
    param([string]$Text)

    # The worm wraps its launch block in two comment lines. Matching whole
    # comment lines keeps notes, reports and source code that only mention
    # the marker out of the result.
    if (-not $Text) { return $false }
    $marker = [regex]::Escape($script:KongTukeScriptMarker)
    $prefix = '(?im)^[ \t]*(?:#|rem\b|::|//|'')[ \t]*'
    return (($Text -match ($prefix + $marker + '[ \t]*\r?$')) -and
            ($Text -match ($prefix + $marker + '-end[ \t]*\r?$')))
}

function Get-KongTukePathHit {
    param([string]$Text)

    if (-not $Text) { return '' }
    $expanded = $Text
    try { $expanded = [Environment]::ExpandEnvironmentVariables($Text) } catch { }
    $lower = $expanded.ToLowerInvariant()

    # vclx370.bpl and vclimg370.bpl are also real Delphi package names, so a
    # name only counts inside the Themes folder or with the loader switch.
    if ($lower -match '\\microsoft\\windows\\themes\\(?:vclreg\.exe|vclx370\.(?:dat|bpl)|vclimg370(?:\.bpl|-host\.exe)|wx\.ps1)') {
        return 'SUOMIRAT file in the Windows Themes folder'
    }
    if ($lower -match '\bvclreg(?:\.exe)?["'']?\s+-q\s+\S*vclx370\.(?:dat|bpl)') {
        return 'SUOMIRAT loader command line'
    }
    if ($lower -match '\\microsoft\\windows\\explorer\\b0(?:["''\\\s]|$)') {
        return 'hidden SUOMIRAT browser profile'
    }
    if (($lower -match '\\(?:appdata|programdata)\\') -and ($lower -match '\bpython\w*\.exe') -and ($lower -match '\\modes\.py\b')) {
        return 'ModeloRAT Python script from the CrashFix campaign'
    }
    if ($lower -match '\\run\.exe["'']?\s+\S*udp\.pyw\b') {
        return 'renamed Python running udp.pyw from the CrashFix campaign'
    }
    if ($lower -match '\\temp\\ct\.exe["'']?\s+\S*@') {
        return 'renamed finger.exe from the CrashFix campaign'
    }
    return ''
}

function Test-CloudOnlyFile {
    param([object]$File)

    # Reading an online-only OneDrive file would download it. The tool stays
    # offline, so those are skipped.
    $mask = 0x1000 -bor 0x40000 -bor 0x400000
    return (([int]$File.Attributes -band $mask) -ne 0)
}

function Get-AutorunValueList {
    $values = New-Object System.Collections.Generic.List[object]
    $keys = @(
        'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run',
        'HKCU:\Software\Microsoft\Windows\CurrentVersion\RunOnce',
        'HKLM:\Software\Microsoft\Windows\CurrentVersion\Run',
        'HKLM:\Software\Microsoft\Windows\CurrentVersion\RunOnce',
        'HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run',
        'HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce',
        'HKCU:\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run',
        'HKLM:\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run'
    )
    foreach ($key in $keys) {
        if (-not (Test-Path -LiteralPath $key)) { continue }
        $item = $null
        try { $item = Get-Item -LiteralPath $key -ErrorAction Stop } catch { continue }
        foreach ($name in $item.GetValueNames()) {
            $value = [string]$item.GetValue($name)
            if (-not $value) { continue }
            $values.Add([pscustomobject]@{ Key = $key; Name = $name; Value = $value }) | Out-Null
        }
    }
    return $values.ToArray()
}

function Test-KongTuke {
    param(
        [string]$AppData = $env:APPDATA,
        [string]$LocalAppData = $env:LOCALAPPDATA,
        [string]$TempDir = $env:TEMP,
        [string]$PublicDir = $env:PUBLIC,
        [string[]]$ScriptRoots = $null,
        [object[]]$RunValues = $null,
        [object[]]$Tasks = $null,
        [object[]]$Processes = $null
    )

    Start-Check 'KongTuke worm and CrashFix guard'

    # SUOMIRAT working folder. Windows keeps only wallpaper data and .theme
    # files here, so any program or script is worth a look.
    if ($AppData) {
        $themes = Join-Path $AppData 'Microsoft\Windows\Themes'
        $files = @()
        if (Test-Path -LiteralPath $themes -PathType Container) {
            try { $files = @(Get-ChildItem -LiteralPath $themes -File -Force -ErrorAction Stop) } catch { $files = @() }
        }

        $known = New-Object System.Collections.Generic.List[string]
        $other = New-Object System.Collections.Generic.List[string]
        $knownPaths = @()
        $otherPaths = @()
        foreach ($file in $files) {
            $isKnown = ($script:KongTukeFileNames -contains $file.Name)
            $isCode = ($script:KongTukeCodeExtensions -contains $file.Extension)
            if (-not $isKnown -and ($isCode -or $file.Extension -ieq '.dat')) {
                $hash = Get-FileSha256 $file.FullName
                if ($hash -and $script:KongTukeKnownHashes.ContainsKey($hash)) { $isKnown = $true }
            }
            if ($isKnown) { $known.Add($file.Name); $knownPaths += $file.FullName }
            elseif ($isCode) { $other.Add($file.Name); $otherPaths += $file.FullName }
        }

        if ($known.Count -gt 0) {
            Add-Finding -Rule 'KONGTUKE-STAGING' -Severity High -Category 'KongTuke' `
                -Title 'SUOMIRAT backdoor files in the Windows Themes folder' -Target $themes `
                -Detail 'Elastic reported this folder as the SUOMIRAT working directory in December 2026. Disconnect from the network, then check every PC that shares folders with this one.' `
                -Data @{ Paths = $knownPaths } `
                -Evidence ('files: ' + (($known | Select-Object -First 6) -join ', '))
        } elseif ($other.Count -gt 0) {
            Add-Finding -Rule 'KONGTUKE-THEMES-REVIEW' -Severity Medium -Category 'KongTuke' `
                -Title 'Program or script in the Windows Themes folder' -Target $themes `
                -Detail 'Windows keeps wallpaper data here, not programs.' `
                -Data @{ Paths = $otherPaths } `
                -Evidence ('files: ' + (($other | Select-Object -First 6) -join ', '))
        }
    }

    # The worm falls back to Users\Public on shares it can write to.
    if ($PublicDir) {
        $pair = @('vclreg.exe', 'vclx370.dat', 'vclx370.bpl' | Where-Object {
            Test-Path -LiteralPath (Join-Path $PublicDir $_) -PathType Leaf
        })
        if ($pair.Count -gt 0) {
            Add-Finding -Rule 'KONGTUKE-STAGING' -Severity High -Category 'KongTuke' `
                -Title 'SUOMIRAT worm files in the Public folder' -Target (Join-Path $PublicDir $pair[0]) `
                -Detail 'The SUOMIRAT worm copies itself here from another infected PC on the network. Do not open the files, and check the other PCs that can write to this one.' `
                -Data @{ Paths = @($pair | ForEach-Object { Join-Path $PublicDir $_ }) } `
                -Evidence ('files: ' + ($pair -join ', '))
        }
    }

    # Hidden browser profile used to run inside the browser and log input.
    # thumbcache_idx.db is a normal file one level up, never inside b0.
    if ($LocalAppData) {
        $hiddenProfile = Join-Path $LocalAppData 'Microsoft\Windows\Explorer\b0'
        if (Test-Path -LiteralPath $hiddenProfile -PathType Container) {
            $seen = @('thumbcache_idx.db', 'Local State', 'Default' | Where-Object {
                Test-Path -LiteralPath (Join-Path $hiddenProfile $_)
            })
            $severity = 'Medium'
            $evidence = 'folder present; no browser data seen'
            if ($seen.Count -gt 0) {
                $severity = 'High'
                $evidence = 'contains ' + ($seen -join ', ')
            }
            Add-Finding -Rule 'KONGTUKE-PROFILE' -Severity $severity -Category 'KongTuke' `
                -Title 'Hidden browser profile used by the SUOMIRAT backdoor' -Target $hiddenProfile `
                -Detail 'Elastic reported a headless browser profile here, with captured activity in thumbcache_idx.db. After the cleanup, change passwords and revoke sessions from a clean device.' `
                -Evidence $evidence
        }
    }

    # CrashFix: portable Python with ModeloRAT, and finger.exe renamed ct.exe.
    if ($AppData -and (Test-Path -LiteralPath $AppData -PathType Container)) {
        $folders = @()
        try { $folders = @(Get-ChildItem -LiteralPath $AppData -Directory -Filter 'WPy64-*' -Force -ErrorAction Stop) } catch { $folders = @() }
        foreach ($folder in $folders) {
            $scripts = @()
            try {
                $scripts = @(Get-ChildItem -LiteralPath $folder.FullName -File -Recurse -Depth 3 -Force -ErrorAction SilentlyContinue |
                    Where-Object { @('modes.py', 'extentions.py', 'udp.pyw') -contains $_.Name })
            } catch { $scripts = @() }

            $severity = 'Medium'
            $evidence = 'portable Python in AppData; no campaign script seen'
            if ($scripts.Count -gt 0) {
                $severity = 'High'
                $evidence = 'scripts: ' + ((@($scripts | ForEach-Object { $_.Name }) | Select-Object -Unique) -join ', ')
            }
            Add-Finding -Rule 'KONGTUKE-PYTHON' -Severity $severity -Category 'KongTuke' `
                -Title 'Portable Python folder used by the CrashFix campaign' -Target $folder.FullName `
                -Detail 'Huntress and Microsoft reported ModeloRAT running from a WinPython folder in AppData. Say no if you installed WinPython there yourself.' `
                -Evidence $evidence
        }
    }

    if ($TempDir) {
        $renamed = Join-Path $TempDir 'ct.exe'
        if (Test-Path -LiteralPath $renamed -PathType Leaf) {
            $original = ''
            try { $original = [string](Get-Item -LiteralPath $renamed -Force -ErrorAction Stop).VersionInfo.OriginalFilename } catch { }
            if ($original -match '(?i)^finger\.exe') {
                Add-Finding -Rule 'KONGTUKE-FINGER' -Severity High -Category 'KongTuke' `
                    -Title 'Renamed finger.exe from the CrashFix campaign' -Target $renamed `
                    -Detail 'The CrashFix command copies the Windows finger tool to ct.exe and uses it to fetch commands. The file itself is a Windows tool, but its presence here means the pasted command ran.' `
                    -Evidence 'original file name: finger.exe'
            }
        }
    }

    # NexShield, the fake ad blocker that starts CrashFix.
    if ($LocalAppData) {
        $browsers = @(
            @{ Name = 'Edge';     Path = 'Microsoft\Edge\User Data' },
            @{ Name = 'Chrome';   Path = 'Google\Chrome\User Data' },
            @{ Name = 'Brave';    Path = 'BraveSoftware\Brave-Browser\User Data' },
            @{ Name = 'Chromium'; Path = 'Chromium\User Data' },
            @{ Name = 'Vivaldi';  Path = 'Vivaldi\User Data' }
        )
        foreach ($browser in $browsers) {
            $userData = Join-Path $LocalAppData $browser.Path
            if (-not (Test-Path -LiteralPath $userData)) { continue }
            $profiles = @()
            try { $profiles = @(Get-ChildItem -LiteralPath $userData -Directory -Force -ErrorAction Stop) } catch { $profiles = @() }
            foreach ($browserProfile in $profiles) {
                foreach ($area in @('Extensions', 'Local Extension Settings')) {
                    $path = Join-Path $browserProfile.FullName ($area + '\' + $script:KongTukeExtensionId)
                    if (-not (Test-Path -LiteralPath $path)) { continue }
                    Add-Finding -Rule 'KONGTUKE-EXTENSION' -Severity High -Category 'KongTuke' `
                        -Title 'NexShield fake ad blocker from the CrashFix campaign' -Target $path `
                        -Detail ('{0} ({1} profile). It crashes the browser on purpose, then asks you to paste a command.' -f $browser.Name, $browserProfile.Name) `
                        -Evidence ('known extension ID ' + $script:KongTukeExtensionId)
                }
            }
        }
    }

    # Scripts the worm wrote or changed. Bounded on purpose: common personal
    # folders, a few levels deep, scripts under 1 MB.
    if ($null -eq $ScriptRoots) {
        $ScriptRoots = @(
            [Environment]::GetFolderPath('Startup'),
            [Environment]::GetFolderPath('CommonStartup'),
            [Environment]::GetFolderPath('Desktop'),
            [Environment]::GetFolderPath('MyDocuments'),
            $PublicDir
        )
    }
    $checked = 0
    foreach ($root in @($ScriptRoots | Where-Object { $_ } | Select-Object -Unique)) {
        if (-not (Test-Path -LiteralPath $root -PathType Container)) { continue }
        foreach ($file in (Get-ChildItem -LiteralPath $root -File -Recurse -Depth 3 -Force -ErrorAction SilentlyContinue)) {
            if ($script:KongTukeScriptExtensions -notcontains $file.Extension) { continue }
            if ($file.Length -gt 1048576 -or (Test-CloudOnlyFile $file)) { continue }
            if (Test-QuietPath $file.FullName) { continue }
            $checked++
            if ($checked -gt 3000) { break }

            if (-not (Test-KongTukeScriptBlock (Get-TextHead -Path $file.FullName -Bytes 1048576))) { continue }

            if ($file.Name -ieq 'ThemeCache.cmd') {
                Add-Finding -Rule 'KONGTUKE-STARTUP' -Severity High -Category 'KongTuke' `
                    -Title 'Startup script written by the SUOMIRAT worm' -Target $file.FullName `
                    -Detail 'This script starts the backdoor at logon. Check the other PCs on your network too.' `
                    -Evidence 'SUOMIRAT worm markers' -Sha256 (Get-FileSha256 $file.FullName)
            } else {
                Add-Finding -Rule 'KONGTUKE-INJECTED' -Severity High -Category 'KongTuke' `
                    -Title 'Script changed by the SUOMIRAT worm' -Target $file.FullName `
                    -Detail 'The worm adds a launch block to scripts it can write to and keeps your own code below it. The tool cuts that block out and keeps the rest. Do not run the script before that.' `
                    -Evidence 'SUOMIRAT worm markers' -Sha256 (Get-FileSha256 $file.FullName)
            }
        }
        if ($checked -gt 3000) { break }
    }

    if ($null -eq $RunValues) { $RunValues = @(Get-AutorunValueList) }
    foreach ($entry in $RunValues) {
        if (-not $entry) { continue }
        $value = [string]$entry.Value
        $valueName = [string]$entry.Name

        $hit = Get-KongTukePathHit -Text $value
        if (-not $hit -and $valueName -ieq 'ThemeCache') { $hit = 'known SUOMIRAT value name ThemeCache' }
        if (-not $hit -and $valueName -ieq 'MonitoringService' -and $value -match '(?i)\bpythonw?\.exe') {
            $hit = 'known ModeloRAT value name MonitoringService'
        }
        if (-not $hit) { continue }

        Add-Finding -Rule 'KONGTUKE-RUN' -Severity High -Category 'KongTuke' `
            -Title 'Autorun value from a KongTuke campaign' `
            -Target ('{0} :: {1}' -f (Format-ShortPath ([string]$entry.Key)), $valueName) `
            -Detail ('{0}' -f (Format-ShortPath $value)) `
            -Data @{ Path = [string]$entry.Key; Name = $valueName } `
            -Evidence $hit
    }

    if ($null -eq $Tasks) {
        $Tasks = @()
        try { $Tasks = @(Get-ScheduledTask -ErrorAction Stop) } catch { $Tasks = @() }
    }
    foreach ($task in $Tasks) {
        if (-not $task) { continue }
        $taskName = [string]$task.TaskName
        $taskPath = [string]$task.TaskPath
        $commands = @(foreach ($action in @($task.Actions)) {
            if ($action) { ('{0} {1}' -f $action.Execute, $action.Arguments).Trim() }
        })
        $line = $commands -join ' ; '

        $severity = 'High'
        $hit = Get-KongTukePathHit -Text $line
        if (-not $hit -and $taskName -ieq 'SoftwareProtection' -and $taskPath -notlike '\Microsoft\*') {
            # The real Windows task lives under \Microsoft\Windows\.
            $severity = 'Medium'
            $hit = 'task name reported in the CrashFix campaign'
        }
        if (-not $hit) { continue }

        Add-Finding -Rule 'KONGTUKE-TASK' -Severity $severity -Category 'KongTuke' `
            -Title 'Scheduled task from a KongTuke campaign' -Target ($taskPath + $taskName) `
            -Detail ('{0}' -f (Format-ShortPath $line)) `
            -Evidence $hit
    }

    if ($null -eq $Processes) {
        $Processes = @()
        try { $Processes = @(Get-CimInstance Win32_Process -ErrorAction Stop) } catch { $Processes = @() }
    }
    foreach ($process in $Processes) {
        if (-not $process) { continue }
        $name = Get-AiAgentProcessField $process @('Name', 'ProcessName')
        $processId = Get-AiAgentProcessField $process @('ProcessId', 'Id')
        $path = Get-AiAgentProcessField $process @('ExecutablePath', 'Path')
        $commandLine = Get-AiAgentProcessField $process @('CommandLine')
        if ($processId -eq [string]$PID) { continue }

        $hit = Get-KongTukePathHit -Text $path
        if (-not $hit) { $hit = Get-KongTukePathHit -Text $commandLine }
        if (-not $hit) { continue }

        $shown = $path
        if ($commandLine) { $shown = $commandLine }
        Add-Finding -Rule 'KONGTUKE-PROCESS' -Severity High -Category 'KongTuke' `
            -Title 'Running process from a KongTuke campaign' -Target ('{0} (PID {1})' -f $name, $processId) `
            -Detail ('{0}. Disconnect from the network until the cleanup is done.' -f (Get-CommandPreview $shown 140)) `
            -Evidence $hit
    }

    Stop-Check
}

#endregion

#region fake cheat and GTA 6 guard

function Get-FakeCheatPathHit {
    param([string]$Text)

    if (-not $Text) { return '' }
    $expanded = $Text
    try { $expanded = [Environment]::ExpandEnvironmentVariables($Text) } catch { }
    $lower = $expanded.ToLowerInvariant()

    if ($lower -match '\\programdata\\windows\\microsoft\\runtimebroker\.exe') {
        return 'Mops Stealer backdoor posing as RuntimeBroker.exe'
    }
    if ($lower -match '\\(?:pkgcache|appdata|localapp|pkg)_[0-9a-z]+\\application\.exe') {
        return 'Mops Stealer loader folder'
    }
    if ($lower -match '(?:^|[\\"\s])dat-[0-9a-f]{8}\.exe') {
        return 'Mops Stealer dropped backdoor'
    }
    if ($lower -match '\\\.%sux\.+[0-9a-f]{16}\.ps1') {
        return 'Mops Stealer script that weakens Defender'
    }
    if ($lower -match '\\ecopower innovations\\[^"]*\.au3' -or $lower -match '\\7zipsfx\.\d+\\dangerous\.au3') {
        return 'AutoIt loader from the fake GTA 6 emulator'
    }
    if ($lower -match '\\runtime-8\.5\.4611-win-x64\\') {
        return 'REVSTEALER folder from the fake GTA 6 installer'
    }
    if ($lower -match 'conhost(?:\.exe)?["'']?\s+--headless\b.*\b(?:powershell|pwsh)\b.*-file\s+["'']?[a-z]:\\programdata\\') {
        return 'hidden every-minute script from the InstallFix campaign'
    }
    return ''
}

function Get-FakeCheatFolderVerdict {
    param([string]$Folder, [string]$Place)

    # .local\bin also belongs to real tools such as uv and pipx. A folder in
    # there only counts with something from the reports inside it.
    $evidence = New-Object System.Collections.Generic.List[string]
    $files = @()
    try { $files = @(Get-ChildItem -LiteralPath $Folder -File -Force -ErrorAction Stop | Select-Object -First 200) } catch { return $null }
    $programs = @($files | Where-Object { $_.Extension -ieq '.exe' })

    $confirmed = $false
    foreach ($program in $programs) {
        if ($program.Length -le 50MB) {
            $hash = Get-FileSha256 $program.FullName
            if ($hash -and $script:FakeCheatHashes.ContainsKey($hash)) {
                $evidence.Add('known sample: ' + $script:FakeCheatHashes[$hash]); $confirmed = $true
            }
        }
        $description = ''
        try { $description = [string]$program.VersionInfo.FileDescription } catch { }
        if ($description.Trim() -ieq 'Display Color Calibration' -and -not (Test-IsSigned $program.FullName)) {
            $evidence.Add($program.Name + ' poses as the Windows color calibration tool, unsigned'); $confirmed = $true
        }
    }
    if ($programs.Count -gt 0 -and @($files | Where-Object { $_.Name -ieq 'pkg.cache' }).Count -gt 0) {
        $evidence.Add('pkg.cache next to the program'); $confirmed = $true
    }
    if (-not $confirmed -and $Place -eq 'Contacts' -and @($programs | Where-Object { -not (Test-IsSigned $_.FullName) }).Count -gt 0) {
        $evidence.Add('unsigned program inside the Contacts folder')
    }
    if ($evidence.Count -eq 0) { return $null }
    return [pscustomobject]@{ Confirmed = $confirmed; Evidence = (($evidence | Select-Object -Unique) -join '; ') }
}

function Test-FakeCheat {
    param(
        [string]$UserProfile = $env:USERPROFILE,
        [string]$LocalAppData = $env:LOCALAPPDATA,
        [string]$ProgramDataDir = $env:ProgramData,
        [string]$TempDir = $env:TEMP,
        [string[]]$DownloadDirs = $null,
        [string]$SoftwareKey = 'HKCU:\Software',
        [object[]]$Tasks = $null,
        [object[]]$Processes = $null,
        [object[]]$RunValues = $null
    )

    Start-Check 'Fake game cheats and GTA 6 installers'

    $advice = 'Fake cheats, script executors and GTA 6 installers were used to spread it in December 2026.'

    # The backdoor copies itself to a folder that only looks like Windows.
    # The real RuntimeBroker.exe lives in System32.
    if ($ProgramDataDir) {
        $broker = Join-Path $ProgramDataDir 'Windows\Microsoft\RuntimeBroker.exe'
        if ((Test-Path -LiteralPath $broker -PathType Leaf) -and -not (Test-QuietPath $broker)) {
            Add-Finding -Rule 'FAKECHEAT-FILE' -Severity High -Category 'FakeCheat' `
                -Title 'Mops Stealer backdoor posing as RuntimeBroker.exe' -Target $broker `
                -Detail ('The real file is only in System32. ' + $advice) `
                -Sha256 (Get-FileSha256 $broker) -Evidence 'path reported by Socket and Huntress'
        }
    }

    # Loader folders: a fixed prefix, a random ending and Application.exe.
    foreach ($base in @(@($LocalAppData, $TempDir, $ProgramDataDir) | Where-Object { $_ } | Select-Object -Unique)) {
        $folders = @()
        try { $folders = @(Get-ChildItem -LiteralPath $base -Directory -Force -ErrorAction Stop | Where-Object { $_.Name -match '^(pkgcache|appdata|localapp|pkg)_[0-9a-z]+$' }) } catch { $folders = @() }
        foreach ($folder in $folders) {
            if (Test-QuietPath $folder.FullName) { continue }
            $program = Join-Path $folder.FullName 'Application.exe'
            if (-not (Test-Path -LiteralPath $program -PathType Leaf)) { continue }
            $severity = 'High'
            $evidence = 'unsigned Application.exe in a loader folder'
            if (Test-IsSigned $program) { $severity = 'Medium'; $evidence = 'folder name from the reports, but the program is signed' }
            Add-Finding -Rule 'FAKECHEAT-FILE' -Severity $severity -Category 'FakeCheat' `
                -Title 'Mops Stealer loader folder' -Target $folder.FullName -Detail $advice -Evidence $evidence
        }
    }

    if ($LocalAppData) {
        $autoIt = Join-Path $LocalAppData 'EcoPower Innovations'
        if (@(Get-ChildItem -LiteralPath $autoIt -Filter '*.au3' -File -Force -ErrorAction SilentlyContinue).Count -gt 0 -and -not (Test-QuietPath $autoIt)) {
            Add-Finding -Rule 'FAKECHEAT-FILE' -Severity High -Category 'FakeCheat' `
                -Title 'AutoIt loader from the fake GTA 6 emulator' -Target $autoIt -Detail $advice `
                -Evidence 'AutoIt script in the folder reported by Huntress'
        }

        # REVSTEALER ships as an MSI that unpacks Node.js and scripts with
        # random names. The version number can change, so the shape counts too.
        $runtimes = @()
        try { $runtimes = @(Get-ChildItem -LiteralPath $LocalAppData -Directory -Force -Filter 'runtime-*-win-x64' -ErrorAction Stop) } catch { $runtimes = @() }
        foreach ($folder in $runtimes) {
            if (Test-QuietPath $folder.FullName) { continue }
            if (-not (Test-Path -LiteralPath (Join-Path $folder.FullName 'node.exe') -PathType Leaf)) { continue }
            $known = ($folder.Name -ieq 'runtime-8.5.4611-win-x64')
            $scripts = @(Get-ChildItem -LiteralPath $folder.FullName -Filter '*.js' -File -Force -ErrorAction SilentlyContinue |
                Where-Object { $_.Name -match '^(?=.*\d)[a-z0-9]{20,30}\.js$' })
            if (-not $known -and $scripts.Count -eq 0) { continue }
            $severity = 'Medium'
            if ($known) { $severity = 'High' }
            Add-Finding -Rule 'FAKECHEAT-FILE' -Severity $severity -Category 'FakeCheat' `
                -Title 'REVSTEALER folder from the fake GTA 6 installer' -Target $folder.FullName -Detail $advice `
                -Evidence 'node.exe with the folder layout reported by Huntress'
        }
    }

    # One folder per fake product, filled by the GitHub ClickFix loader.
    if ($UserProfile) {
        foreach ($place in @(@('Local', '.local\bin'), @('Contacts', 'Contacts\lib'))) {
            $folders = @()
            try { $folders = @(Get-ChildItem -LiteralPath (Join-Path $UserProfile $place[1]) -Directory -Force -ErrorAction Stop) } catch { $folders = @() }
            foreach ($folder in $folders) {
                if ((Test-QuietPath $folder.FullName) -or (Test-IsLink $folder)) { continue }
                $verdict = Get-FakeCheatFolderVerdict -Folder $folder.FullName -Place $place[0]
                if (-not $verdict) { continue }
                $severity = 'Medium'
                if ($verdict.Confirmed) { $severity = 'High' }
                Add-Finding -Rule 'FAKECHEAT-FILE' -Severity $severity -Category 'FakeCheat' `
                    -Title 'Infostealer installed by a fake GitHub cheat page' -Target $folder.FullName `
                    -Detail $advice -Evidence $verdict.Evidence
            }
        }
    }

    # Downloads that were never opened, and what the droppers leave behind.
    if ($null -eq $DownloadDirs) {
        $DownloadDirs = @()
        if ($UserProfile) { $DownloadDirs += @('Downloads', 'Desktop') | ForEach-Object { Join-Path $UserProfile $_ } }
        $DownloadDirs += [Environment]::GetFolderPath('Desktop')
    }
    $seen = @{}
    foreach ($directory in @($DownloadDirs) + @($TempDir)) {
        if (-not $directory -or -not (Test-Path -LiteralPath $directory -PathType Container)) { continue }
        $files = @(Get-ChildItem -LiteralPath $directory -File -Recurse -Depth 3 -Force -ErrorAction SilentlyContinue |
            Where-Object { $_.Name -match $script:FakeCheatNamePattern })
        foreach ($file in $files) {
            if ($seen.ContainsKey($file.FullName) -or (Test-QuietPath $file.FullName) -or (Test-CloudOnlyFile $file)) { continue }
            $seen[$file.FullName] = $true

            if ($file.Name -match '^dat-[0-9a-f]{8}\.exe$') {
                if (Test-IsSigned $file.FullName) { continue }
                Add-Finding -Rule 'FAKECHEAT-FILE' -Severity High -Category 'FakeCheat' `
                    -Title 'Mops Stealer dropped backdoor' -Target $file.FullName -Detail $advice `
                    -Sha256 (Get-FileSha256 $file.FullName) -Evidence 'unsigned program with the reported name pattern'
                continue
            }
            if ($file.Name -match '^\.%SuX\.+[0-9a-f]{16}\.ps1$') {
                Add-Finding -Rule 'FAKECHEAT-FILE' -Severity High -Category 'FakeCheat' `
                    -Title 'Mops Stealer script that weakens Defender' -Target $file.FullName -Detail $advice `
                    -Sha256 (Get-FileSha256 $file.FullName) -Evidence 'script with the reported name pattern'
                continue
            }
            if ($file.Name -ieq 'Dangerous.au3') {
                Add-Finding -Rule 'FAKECHEAT-FILE' -Severity High -Category 'FakeCheat' `
                    -Title 'AutoIt loader from the fake GTA 6 emulator' -Target $file.FullName -Detail $advice `
                    -Sha256 (Get-FileSha256 $file.FullName) -Evidence 'script name reported by Huntress'
                continue
            }

            # Everything else needs an exact hash. A real trainer or a real
            # libcurl.dll with the same name stays where it is.
            if ($file.Length -gt 300MB) { continue }
            $hash = Get-FileSha256 $file.FullName
            if (-not $hash -or -not $script:FakeCheatHashes.ContainsKey($hash)) { continue }
            Add-Finding -Rule 'FAKECHEAT-FILE' -Severity High -Category 'FakeCheat' `
                -Title 'Fake game cheat or installer that carries an infostealer' -Target $file.FullName `
                -Detail $advice -Sha256 $hash -Evidence ('known sample: ' + $script:FakeCheatHashes[$hash])
        }
    }

    # Stolen-data modules and the saved server address live in the registry.
    if ($SoftwareKey) {
        $modules = Join-Path $SoftwareKey 'WinRAR\Libs'
        $item = $null
        if (Test-Path -LiteralPath $modules) { $item = Get-Item -LiteralPath $modules -ErrorAction SilentlyContinue }
        if ($item) {
            $chunks = @($item.GetValueNames() | Where-Object { $_ -match '_(?:temp)?chunk_\d*' })
            if ($chunks.Count -gt 0) {
                Add-Finding -Rule 'FAKECHEAT-MODULES' -Severity High -Category 'FakeCheat' `
                    -Title 'Mops Stealer modules stored in the registry' -Target $modules `
                    -Detail 'WinRAR does not use this key. The stealer keeps its plugins here instead of in a file.' `
                    -Data @{ Path = $modules } -Evidence ('{0} module part(s)' -f $chunks.Count)
            }
        }

        # Windows has an EventSystem key of its own. Only the value counts.
        $system = Join-Path $SoftwareKey 'Microsoft\EventSystem'
        $item = $null
        if (Test-Path -LiteralPath $system) { $item = Get-Item -LiteralPath $system -ErrorAction SilentlyContinue }
        if ($item) {
            $server = [string]$item.GetValue('System')
            if ($server -match '^(?:\w+://)?(?:[a-z0-9-]+\.)+(?:[a-z]{2,}|\d{1,3})(?::\d+)?/?$') {
                Add-Finding -Rule 'FAKECHEAT-SERVER' -Severity High -Category 'FakeCheat' `
                    -Title 'Server address saved by Mops Stealer' -Target ('{0} :: System' -f $system) `
                    -Detail $server -Data @{ Path = $system; Name = 'System' } -Evidence 'host name in a value Windows does not write'
            }
        }
    }

    if ($null -eq $RunValues) { $RunValues = @(Get-AutorunValueList) }
    foreach ($entry in @($RunValues)) {
        if (-not $entry) { continue }
        $hit = Get-FakeCheatPathHit -Text ([string]$entry.Value)
        if (-not $hit) { continue }
        Add-Finding -Rule 'FAKECHEAT-RUN' -Severity High -Category 'FakeCheat' `
            -Title 'Autorun value starts a fake cheat payload' -Target ('{0} :: {1}' -f (Format-ShortPath ([string]$entry.Key)), $entry.Name) `
            -Detail (Format-ShortPath ([string]$entry.Value)) -Data @{ Path = [string]$entry.Key; Name = [string]$entry.Name } -Evidence $hit
    }

    # The general task check skips \Microsoft\. This malware hides its tasks
    # there on purpose, so the exact names are looked up here.
    if ($null -eq $Tasks) {
        $Tasks = @()
        try { $Tasks = @(Get-ScheduledTask -ErrorAction Stop) } catch { $Tasks = @() }
    }
    foreach ($task in @($Tasks)) {
        if (-not $task) { continue }
        $fullName = [string]$task.TaskPath + [string]$task.TaskName
        $line = @(foreach ($action in @($task.Actions)) {
            if ($action) { ('{0} {1}' -f $action.Execute, $action.Arguments).Trim() }
        }) -join ' ; '

        $hit = Get-FakeCheatPathHit -Text $line
        if (-not $hit -and $script:FakeCheatTasks -contains $fullName) { $hit = 'task name reported for Mops Stealer' }
        if (-not $hit -and @('SolarCraft', 'Hospital') -contains [string]$task.TaskName -and $line -match '(?i)autoit|\.au3\b') {
            $hit = 'task name reported for the fake GTA 6 emulator'
        }
        if (-not $hit) { continue }

        Add-Finding -Rule 'FAKECHEAT-TASK' -Severity High -Category 'FakeCheat' `
            -Title 'Scheduled task that restarts a fake cheat payload' -Target $fullName `
            -Detail (Format-ShortPath $line) -Evidence $hit

        # The task is only the starter. Take the script it runs as well.
        if ($line -match '(?i)-file\s+["'']?([a-z]:\\programdata\\[^"'';]+?\.\w{2,4})(?=["''\s;]|$)') {
            $scriptPath = $Matches[1]
            if (Test-Path -LiteralPath $scriptPath -PathType Leaf) {
                Add-Finding -Rule 'FAKECHEAT-FILE' -Severity High -Category 'FakeCheat' `
                    -Title 'Script started every minute by a hidden task' -Target $scriptPath `
                    -Detail 'Fake install pages for AI coding tools used this in December 2026.' `
                    -Sha256 (Get-FileSha256 $scriptPath) -Evidence $hit
            }
        }
    }

    if ($null -eq $Processes) {
        $Processes = @()
        try { $Processes = @(Get-CimInstance Win32_Process -ErrorAction Stop) } catch { $Processes = @() }
    }
    foreach ($process in @($Processes)) {
        if (-not $process) { continue }
        $processId = Get-AiAgentProcessField $process @('ProcessId', 'Id')
        if ($processId -eq [string]$PID) { continue }
        $path = Get-AiAgentProcessField $process @('ExecutablePath', 'Path')
        $commandLine = Get-AiAgentProcessField $process @('CommandLine')
        $name = Get-AiAgentProcessField $process @('Name', 'ProcessName')

        $data = @{}
        $hit = Get-FakeCheatPathHit -Text $path
        if (-not $hit) {
            $hit = Get-FakeCheatPathHit -Text $commandLine
            # An editor can have one of these files open without running it.
            if ($name -notmatch '(?i)^(powershell|pwsh|cmd|conhost|autoit3(_x64)?|node|wscript|cscript|dat-[0-9a-f]{8}|application|runtimebroker)(\.exe)?$') { $data.Tier = 'Review' }
        }
        if (-not $hit) { continue }

        $shown = $path
        if ($commandLine) { $shown = $commandLine }
        Add-Finding -Rule 'FAKECHEAT-PROCESS' -Severity High -Category 'FakeCheat' `
            -Title 'Fake cheat payload is running' -Target ('{0} (PID {1})' -f $name, $processId) `
            -Detail ('{0}. Disconnect from the network until the cleanup is done.' -f (Get-CommandPreview $shown 140)) `
            -Data $data -Evidence $hit
    }

    Stop-Check
}

#endregion

#region weakened security settings

function Get-DefenderPreference {
    # Fails when Defender is off or another antivirus is in charge. Then
    # there is nothing to repair here.
    try { return (Get-MpPreference -ErrorAction Stop) } catch { return $null }
}

function Get-ExclusionVerdict {
    param([ValidateSet('Path', 'Process', 'Extension')][string]$Kind, [string]$Value)

    $result = [pscustomobject]@{ Level = ''; Reason = '' }
    if (-not $Value) { return $result }
    $text = $Value.Trim().Trim('"')
    try { $text = [Environment]::ExpandEnvironmentVariables($text) } catch { }
    $text = ($text.ToLowerInvariant() -replace '\\\*(\.\*)?$', '').TrimEnd('\')

    if ($Kind -eq 'Extension') {
        if (@('exe', 'dll', 'ps1', 'bat', 'cmd', 'vbs', 'js', 'msi', 'scr', 'hta') -contains $text.TrimStart('*').TrimStart('.')) {
            $result.Level = 'Medium'; $result.Reason = 'Defender skips every file of this type'
        }
        return $result
    }

    $hit = Get-FakeCheatPathHit -Text $text
    if (-not $hit -and $text -match '\\(?:pkgcache|appdata|localapp|pkg)_[0-9a-z]+$') { $hit = 'Mops Stealer loader folder' }
    if (-not $hit -and $Kind -eq 'Path' -and $text -match '^[a-z]:\\programdata\\(?:windows|windows\\microsoft|microsoft\\windows)$') {
        $hit = 'exclusion that Mops Stealer adds for its backdoor'
    }
    if ($hit) { $result.Level = 'High'; $result.Reason = $hit; return $result }

    if ($Kind -eq 'Process') {
        if (($text -split '\\')[-1] -match '^(powershell|pwsh|cmd|wscript|cscript|mshta|rundll32|regsvr32|conhost)\.exe$') {
            $result.Level = 'Medium'; $result.Reason = 'Defender ignores everything this Windows tool opens'
        }
        return $result
    }

    if ($text -match '^[a-z]:$') {
        $result.Level = 'Medium'; $result.Reason = 'Defender skips the whole drive'
    } elseif ($text -match '^[a-z]:\\(?:programdata|windows|windows\\(?:system32|syswow64|temp)|program files(?: \(x86\))?)$' -or
              $text -match '^[a-z]:\\users(?:\\[^\\]+(?:\\(?:downloads|desktop|documents|appdata|appdata\\(?:local|locallow|roaming|local\\temp)))?)?$') {
        $result.Level = 'Medium'; $result.Reason = 'Defender skips a whole folder where malware usually lands'
    }
    return $result
}

function Test-SecuritySettings {
    param(
        [object]$Preference = $null,
        [string]$ExplorerKey = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer',
        [string]$SystemPolicyKey = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\System',
        [string[]]$ToolPolicyKeys = @(
            'HKCU:\Software\Microsoft\Windows\CurrentVersion\Policies\System',
            'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System',
            'HKCU:\Software\Policies\Microsoft\Windows\System'
        )
    )

    Start-Check 'Weakened security settings'

    if ($null -eq $Preference) { $Preference = Get-DefenderPreference }
    if ($Preference) {
        $entries = New-Object System.Collections.Generic.List[object]
        foreach ($kind in @('Path', 'Process', 'Extension')) {
            foreach ($value in @($Preference.('Exclusion' + $kind))) {
                # Without administrator rights Windows returns a sentence here.
                if (-not $value -or [string]$value -like 'N/A*') { continue }
                $verdict = Get-ExclusionVerdict -Kind $kind -Value ([string]$value)
                if (-not $verdict.Level) { continue }
                $entries.Add([pscustomobject]@{ Kind = $kind; Value = [string]$value; Level = $verdict.Level; Reason = $verdict.Reason })
            }
        }

        # The stealer excludes Temp, Downloads and ProgramData in the same
        # run. Next to its own entry those are not the user's choice.
        $campaign = @($entries | Where-Object { $_.Level -eq 'High' }).Count -gt 0
        foreach ($entry in $entries) {
            $detail = $entry.Reason
            $severity = $entry.Level
            if ($campaign -and $severity -eq 'Medium' -and $entry.Kind -eq 'Path') {
                $severity = 'High'
                $detail += '; found next to an exclusion added by malware'
            } elseif ($severity -eq 'Medium') {
                $detail += '. Say no if you added it yourself.'
            }
            Add-Finding -Rule 'DEFENDER-EXCLUSION' -Severity $severity -Category Posture `
                -Title 'Windows Defender was told to look away' -Target ('{0} exclusion :: {1}' -f $entry.Kind, $entry.Value) `
                -Detail $detail -Data @{ Kind = $entry.Kind; Value = $entry.Value }
        }

        $maps = [string]$Preference.MAPSReporting
        $samples = [string]$Preference.SubmitSamplesConsent
        if (@('0', 'Disabled') -contains $maps -and @('2', 'NeverSend') -contains $samples) {
            $severity = 'Info'
            $data = @{ Maps = 0; Samples = 2 }
            if ($campaign) { $severity = 'Medium'; $data.Tier = 'Fix' }
            Add-Finding -Rule 'DEFENDER-CLOUD-OFF' -Severity $severity -Category Posture `
                -Title 'Defender cloud protection and sample submission are off' -Target 'Windows Defender cloud protection' `
                -Detail 'Infostealers switch both off so new malware is not recognised. Say no if you did it for privacy.' -Data $data
        }
    }

    if (Test-Path -LiteralPath $ExplorerKey) {
        $item = Get-Item -LiteralPath $ExplorerKey -ErrorAction SilentlyContinue
        if ($item -and [string]$item.GetValue('SmartScreenEnabled') -ieq 'Off') {
            Add-Finding -Rule 'SMARTSCREEN-OFF' -Severity Info -Category Posture `
                -Title 'SmartScreen does not check downloaded programs' -Target ($ExplorerKey + ' :: SmartScreenEnabled') `
                -Detail 'Windows no longer warns about unknown downloads. Say no if you turned it off yourself.' `
                -Data @{ Path = $ExplorerKey; Name = 'SmartScreenEnabled'; Value = 'Warn'; Type = 'String' }
        }
    }
    if (Test-Path -LiteralPath $SystemPolicyKey) {
        $item = Get-Item -LiteralPath $SystemPolicyKey -ErrorAction SilentlyContinue
        if ($item -and $item.GetValueNames() -contains 'EnableSmartScreen' -and [string]$item.GetValue('EnableSmartScreen') -eq '0') {
            Add-Finding -Rule 'SMARTSCREEN-POLICY' -Severity Info -Category Posture `
                -Title 'A policy keeps SmartScreen off' -Target ($SystemPolicyKey + ' :: EnableSmartScreen') `
                -Detail 'Say no if this PC belongs to a company or you set it yourself.' `
                -Data @{ Path = $SystemPolicyKey; Name = 'EnableSmartScreen' }
        }
    }

    $tools = @{ DisableTaskMgr = 'Task Manager'; DisableRegistryTools = 'Registry Editor'; DisableCMD = 'Command Prompt' }
    foreach ($key in $ToolPolicyKeys) {
        if (-not (Test-Path -LiteralPath $key)) { continue }
        $item = Get-Item -LiteralPath $key -ErrorAction SilentlyContinue
        if (-not $item) { continue }
        foreach ($name in @($tools.Keys | Sort-Object)) {
            $value = [string]$item.GetValue($name)
            if (-not $value -or $value -eq '0') { continue }
            Add-Finding -Rule 'TOOL-LOCKED' -Severity Medium -Category Posture `
                -Title ('{0} is blocked on this PC' -f $tools[$name]) -Target ('{0} :: {1}' -f $key, $name) `
                -Detail 'Malware does this so you cannot stop it. Say no if this PC belongs to a school or a company.' `
                -Data @{ Path = $key; Name = $name }
        }
    }

    Stop-Check
}

#endregion

#region logon hooks

function Get-ScriptFileVerdict {
    param([string]$Path)

    # Reads a script that something starts at logon and says why it looks
    # like part of a paste-and-run infection. Empty means no strong signal.
    if (-not $Path -or -not (Test-Path -LiteralPath $Path -PathType Leaf)) { return '' }
    $item = $null
    try { $item = Get-Item -LiteralPath $Path -Force -ErrorAction Stop } catch { return '' }
    if (Test-CloudOnlyFile $item) { return '' }

    $text = Get-TextHead -Path $Path -Bytes 65536
    if (-not $text) { return '' }
    if ($text -match 'MrBeastScamRemover-Engine-Marker') { return '' }

    if (Test-KongTukeScriptBlock $text) { return 'SUOMIRAT worm markers' }
    $hit = Get-KongTukePathHit -Text $text
    if ($hit) { return $hit }
    $family = Get-FamilyTextHit $text
    if ($family -and $script:FamilyWeakMarkers -notcontains $family) { return 'matches a known scam indicator: ' + $family }

    # Line by line, so unrelated lines cannot add up to a match.
    foreach ($line in ($text -split '\r?\n' | Select-Object -First 400)) {
        $verdict = Get-ClickFixVerdict -Text $line
        if ($verdict.Match) { return (($verdict.Reasons | Select-Object -First 3) -join '; ') }
    }
    return ''
}

function Get-CommandTargetPath {
    param([string]$Command)

    if (-not $Command) { return '' }
    $expanded = $Command.Trim()
    try { $expanded = [Environment]::ExpandEnvironmentVariables($expanded) } catch { }
    if ($expanded -match '^"([^"]+)"') { return $Matches[1] }
    if ($expanded -match '(?i)^(.+?\.(?:exe|com|scr|bat|cmd|ps1|vbs|vbe|js|jse|wsf|hta))(?:\s|$)') { return $Matches[1] }
    return ($expanded -split '\s+')[0]
}

function Get-LogonHookVerdict {
    param([string]$Kind, [string]$Command)

    if ([string]::IsNullOrWhiteSpace($Command)) { return $null }
    $target = Get-CommandTargetPath $Command

    $why = Get-KongTukePathHit -Text $Command
    if (-not $why) {
        $risk = Get-CommandRisk $Command
        if ($risk.Score -ge 5) {
            $why = ($risk.Reasons | Select-Object -First 3) -join '; '
            if (-not $why) { $why = 'command profile' }
        }
    }
    if (-not $why -and $target -match '(?i)\.(bat|cmd|ps1|vbs|vbe|js|jse|wsf|hta)$') {
        $why = Get-ScriptFileVerdict -Path $target
    }
    if ($why) { return [pscustomobject]@{ Severity = 'High'; Evidence = $why } }

    # Shell add-ons that document this value for their own setup.
    # Every part of a chained command has to be one of them.
    if ($Kind -eq 'AutoRun') {
        $foreign = @($Command -split '[&|]+' | Where-Object {
            $_.Trim(' ', '@', '(', ')') -and $_ -notmatch '(?i)\b(clink|conda_hook|ansicon|doskey|cmder|chcp)\b'
        })
        if ($foreign.Count -eq 0) { return $null }
    }

    if ($Kind -eq 'ScreenSaver') {
        if ($target -notmatch '\\') { return $null }
        $writable = ($target -match '(?i)\\windows\\(temp|tasks|tracing)\\')
        foreach ($root in @($env:SystemRoot, $env:ProgramFiles, ${env:ProgramFiles(x86)})) {
            if ($root -and -not $writable -and $target -match '(?i)\.scr$' -and
                $target.StartsWith($root.TrimEnd('\') + '\', [StringComparison]::OrdinalIgnoreCase)) { return $null }
        }
        if (-not (Test-Path -LiteralPath $target)) { return $null }
        if (Test-IsSigned $target) { return $null }
    }

    return [pscustomobject]@{ Severity = 'Medium'; Evidence = 'set, but no known scam pattern' }
}

function Get-GroupPolicyScriptEntries {
    param([string]$Root)

    $entries = New-Object System.Collections.Generic.List[object]
    foreach ($scope in @('Machine', 'User')) {
        foreach ($name in @('scripts.ini', 'psscripts.ini')) {
            $folder = Join-Path $Root ($scope + '\Scripts')
            $ini = Join-Path $folder $name
            if (-not (Test-Path -LiteralPath $ini -PathType Leaf)) { continue }

            $section = ''
            $commands = [ordered]@{}
            $parameters = @{}
            foreach ($line in ((Get-TextHead -Path $ini -Bytes 65536) -split '\r?\n')) {
                if ($line -match '^\s*\[(\w+)\]') { $section = $Matches[1]; continue }
                if ($line -match '^\s*(\d+)CmdLine\s*=\s*(.*?)\s*$') {
                    $commands["$section|$($Matches[1])"] = $Matches[2]
                } elseif ($line -match '^\s*(\d+)Parameters\s*=\s*(.*?)\s*$') {
                    $parameters["$section|$($Matches[1])"] = $Matches[2]
                }
            }

            foreach ($key in $commands.Keys) {
                $command = [string]$commands[$key]
                if (-not $command) { continue }
                $when, $index = $key -split '\|'
                # A bare file name is relative to the policy script folder.
                if ($command -notmatch '[\\/%]') { $command = Join-Path (Join-Path $folder $when) $command }
                if ($command -match '\s' -and $command -notmatch '^"') { $command = '"' + $command + '"' }
                $entries.Add([pscustomobject]@{
                    Kind    = 'GroupPolicy'
                    Title   = ('Group Policy {0} script' -f $when.ToLowerInvariant())
                    Target  = ('{0} :: {1} {2}' -f $ini, $when, $index)
                    Command = ('{0} {1}' -f $command, $parameters[$key]).Trim()
                }) | Out-Null
            }
        }
    }
    return $entries.ToArray()
}

function Get-LogonHookEntries {
    $sources = @(
        @{ Kind = 'LogonScript'; Title = 'Logon script set in the user environment'; Path = 'HKCU:\Environment'; Name = 'UserInitMprLogonScript' },
        @{ Kind = 'AutoRun'; Title = 'Command Processor AutoRun'; Path = 'HKCU:\Software\Microsoft\Command Processor'; Name = 'AutoRun' },
        @{ Kind = 'AutoRun'; Title = 'Command Processor AutoRun'; Path = 'HKLM:\Software\Microsoft\Command Processor'; Name = 'AutoRun' },
        @{ Kind = 'AutoRun'; Title = 'Command Processor AutoRun'; Path = 'HKLM:\Software\WOW6432Node\Microsoft\Command Processor'; Name = 'AutoRun' },
        @{ Kind = 'LegacyLoad'; Title = 'Legacy Windows Load value'; Path = 'HKCU:\Software\Microsoft\Windows NT\CurrentVersion\Windows'; Name = 'Load' },
        @{ Kind = 'LegacyLoad'; Title = 'Legacy Windows Run value'; Path = 'HKCU:\Software\Microsoft\Windows NT\CurrentVersion\Windows'; Name = 'Run' },
        @{ Kind = 'ScreenSaver'; Title = 'Screen saver outside the Windows folder'; Path = 'HKCU:\Control Panel\Desktop'; Name = 'SCRNSAVE.EXE' }
    )

    $entries = New-Object System.Collections.Generic.List[object]
    foreach ($source in $sources) {
        if (-not (Test-Path -LiteralPath $source.Path)) { continue }
        $value = ''
        try { $value = [string](Get-Item -LiteralPath $source.Path -ErrorAction Stop).GetValue($source.Name) } catch { continue }
        if (-not $value) { continue }
        $entries.Add([pscustomobject]@{
            Kind    = $source.Kind
            Title   = $source.Title
            Target  = ('{0} :: {1}' -f $source.Path, $source.Name)
            Command = $value
        }) | Out-Null
    }
    return $entries.ToArray()
}

function Test-LogonHooks {
    param(
        [object[]]$Hooks = $null,
        [string]$PolicyRoot = (Join-Path $env:SystemRoot 'System32\GroupPolicy')
    )

    Start-Check 'Hidden logon hooks and policy scripts'

    if ($null -eq $Hooks) { $Hooks = @(Get-LogonHookEntries) }
    if ($PolicyRoot) { $Hooks = @($Hooks) + @(Get-GroupPolicyScriptEntries -Root $PolicyRoot) }

    foreach ($hook in $Hooks) {
        if (-not $hook) { continue }
        $verdict = Get-LogonHookVerdict -Kind $hook.Kind -Command $hook.Command
        if (-not $verdict) { continue }

        $rule = 'LOGON-HOOK'
        if ($hook.Kind -eq 'GroupPolicy') { $rule = 'POLICY-SCRIPT' }
        Add-Finding -Rule $rule -Severity $verdict.Severity -Category 'Logon hook' `
            -Title $hook.Title -Target $hook.Target `
            -Detail ('{0}. This runs without appearing in the Startup folder or Task Manager.' -f (Format-ShortPath $hook.Command)) `
            -Evidence $verdict.Evidence
    }

    Stop-Check
}

#endregion

#region ClickFix sideload staging guard

function Test-SideloadStagingName {
    param([string]$Folder)

    if (-not $Folder) { return $false }
    $leaf = ''
    try { $leaf = [IO.Path]::GetFileName($Folder.TrimEnd('\')) } catch { $leaf = '' }
    if (-not $leaf) { return $false }
    if ($script:SideloadStagingFolderNames -contains $leaf.ToLowerInvariant()) { return $true }
    return ($leaf -match $script:SideloadStagingNamePattern)
}

function Test-SideloadAppFolder {
    param(
        [string]$Folder,
        [object[]]$Libraries = @()
    )

    if ($Libraries.Count -gt 8) { return $true }
    if (-not $Folder) { return $false }
    if (-not (Test-Path -LiteralPath $Folder -PathType Container)) { return $false }

    foreach ($marker in $script:SideloadAppMarkers) {
        if (Test-Path -LiteralPath (Join-Path $Folder $marker) -PathType Leaf) { return $true }
    }
    foreach ($dir in $script:SideloadAppDirs) {
        if (Test-Path -LiteralPath (Join-Path $Folder $dir) -PathType Container) { return $true }
    }
    return $false
}

function Get-SideloadPathHit {
    param([string]$Text)

    if (-not $Text) { return '' }
    $expanded = $Text
    try { $expanded = [Environment]::ExpandEnvironmentVariables($Text) } catch { }
    $lower = $expanded.ToLowerInvariant()

    if ($lower -match '\\programdata\\[0-9a-f]{16}\\') {
        return '16-character hex staging folder under ProgramData from the 2026 Huntress ClickFix report'
    }
    if ($lower -match '\\programdata\\dutekbot\\') {
        return 'DutekBot staging folder under ProgramData from the 2026 Deception.Pro report'
    }
    if ($lower -match '\\temp\\\d{13}\\') {
        return '13-digit staging folder in Temp from the 2026 Deception.Pro report'
    }
    if ($lower -match '\\temp\\[a-z0-9]{16}\\vb7to8\.exe') {
        return 'random Temp staging folder from the 2026 Elastic ClickFix report'
    }
    return ''
}

function Get-SideloadFolderVerdict {
    param(
        [string]$Folder,
        [object[]]$Executables = @(),
        [object[]]$Libraries = @()
    )

    $results = New-Object System.Collections.Generic.List[object]
    if (-not $Folder) { return $results.ToArray() }
    $badNames = New-Object System.Collections.Generic.List[string]

    $signedHosts = New-Object System.Collections.Generic.List[object]
    $renamedHosts = New-Object System.Collections.Generic.List[object]
    $knownHosts = New-Object System.Collections.Generic.List[object]

    foreach ($exe in @($Executables)) {
        if (-not $exe) { continue }
        $name = [string]$exe.Name
        if (-not $name) { continue }

        # Update.exe is a normal helper in many app folders and is excluded
        # from this guard so updater folders never look like a sideload host.
        if ($name -ieq 'Update.exe') { continue }
        if (-not [bool]$exe.Signed) { continue }

        $original = ''
        try { $original = ([string]$exe.OriginalFilename).Trim() } catch { $original = '' }
        $originalName = ''
        if ($original) {
            try { $originalName = [IO.Path]::GetFileName($original) } catch { $originalName = $original }
        }
        $company = ''
        try { $company = ([string]$exe.Company).Trim() } catch { $company = '' }

        $label = $name
        if ($company) { $label = '{0} ({1})' -f $name, $company }

        $nameLower = $name.ToLowerInvariant()
        $origLower = $originalName.ToLowerInvariant()
        $isRenamed = ($originalName -match '(?i)\.(exe|dll)$' -and ($originalName -ine $name))

        $signedHosts.Add($exe) | Out-Null
        if ($isRenamed) {
            $renamedHosts.Add([pscustomobject]@{ Name = $name; Label = $label; Original = $originalName }) | Out-Null
        }

        $knownReason = ''
        if (($script:SideloadSystemHosts -contains $nameLower) -or ($origLower -and ($script:SideloadSystemHosts -contains $origLower))) {
            $knownReason = 'known Windows host binary'
        } elseif ($isRenamed -and (($script:SideloadNamedHosts -contains $origLower) -or ($script:SideloadNamedHosts -contains $nameLower))) {
            $knownReason = 'renamed known sideload host'
        }
        if ($knownReason) {
            $knownHosts.Add([pscustomobject]@{ Name = $name; Label = $label; Original = $originalName; Reason = $knownReason }) | Out-Null
            $badNames.Add($name)
        }
    }

    $unsignedNames = New-Object System.Collections.Generic.List[string]
    $systemNames = New-Object System.Collections.Generic.List[string]
    $knownHashNames = New-Object System.Collections.Generic.List[string]

    foreach ($dll in @($Libraries)) {
        if (-not $dll) { continue }
        $name = [string]$dll.Name
        if (-not $name) { continue }
        $signed = [bool]$dll.Signed
        $isSystemName = [bool]$dll.SystemName
        $hash = ''
        try { $hash = ([string]$dll.Sha256).ToUpperInvariant() } catch { $hash = '' }

        if (-not $signed) {
            if ($unsignedNames -notcontains $name) { $unsignedNames.Add($name) | Out-Null }
            $isIgnoredName = ($name.ToLowerInvariant() -match $script:SideloadIgnoredDllPattern)
            if ($isSystemName -and -not $isIgnoredName) {
                if ($systemNames -notcontains $name) { $systemNames.Add($name) | Out-Null }
            }
        }
        if ($hash -and $script:SideloadKnownHashes.ContainsKey($hash)) {
            $knownHashNames.Add(('{0} ({1})' -f $name, $script:SideloadKnownHashes[$hash])) | Out-Null
        }
    }

    $appLike = $false
    if ($unsignedNames.Count -gt 0) {
        $appLike = Test-SideloadAppFolder -Folder $Folder -Libraries $Libraries
    }

    $pairSystem  = (-not $appLike) -and ($signedHosts.Count -gt 0 -and $unsignedNames.Count -gt 0 -and $systemNames.Count -gt 0)
    $pairRenamed = (-not $appLike) -and ($signedHosts.Count -gt 0 -and $unsignedNames.Count -gt 0 -and $renamedHosts.Count -gt 0)
    $pairSignal  = ($pairSystem -or $pairRenamed)
    $stagingName = Test-SideloadStagingName -Folder $Folder
    $hasHigh     = (($knownHosts.Count -gt 0) -or ($knownHashNames.Count -gt 0) -or ($pairSignal -and $stagingName))
    $hasReview   = ((-not $appLike) -and ($pairSignal -or ($systemNames.Count -gt 0)))
    if (-not ($hasHigh -or $hasReview)) { return $results.ToArray() }

    # A staging folder holds nothing else, so it goes as a whole. In a normal
    # folder such as Downloads only the matching files are moved.
    $files = @()
    $tier = 'Review'
    if ($hasHigh -and $stagingName -and (Test-SafeToMove $Folder)) {
        $files = @($Folder)
        $tier = 'Fix'
    } else {
        foreach ($item in $renamedHosts) { if ($pairSignal) { $badNames.Add($item.Name) } }
        foreach ($dll in @($Libraries)) {
            if (-not $dll -or [bool]$dll.Signed) { continue }
            $hash = ([string]$dll.Sha256).ToUpperInvariant()
            $isKnownHash = ($hash -and $script:SideloadKnownHashes.ContainsKey($hash))
            if ($isKnownHash -or (-not $appLike -and ($knownHosts.Count -gt 0 -or $pairRenamed)) -or $systemNames -contains [string]$dll.Name) {
                $badNames.Add([string]$dll.Name)
            }
        }
        $files = @($badNames | Select-Object -Unique | ForEach-Object { Join-Path $Folder $_ })
        if ($knownHashNames.Count -gt 0 -or ($knownHosts.Count -gt 0 -and $unsignedNames.Count -gt 0 -and -not $appLike)) { $tier = 'Fix' }
    }

    $evidence = New-Object System.Collections.Generic.List[string]
    if ($pairSignal) {
        $shownHosts = @($signedHosts | ForEach-Object { [string]$_.Name } | Select-Object -Unique | Select-Object -First 4) -join ', '
        $shownDlls = @($unsignedNames | Select-Object -First 4) -join ', '
        $evidence.Add(('signed EXE: {0}; unsigned DLL: {1}' -f $shownHosts, $shownDlls)) | Out-Null
        if ($pairSystem) {
            $evidence.Add(('DLL copies a Windows system DLL name: {0}' -f ((@($systemNames | Select-Object -Unique)) -join ', '))) | Out-Null
        }
        if ($pairRenamed) {
            $evidence.Add(('renamed signed EXE: {0}' -f ((@($renamedHosts | ForEach-Object { '{0} (original {1})' -f $_.Name, $_.Original } | Select-Object -Unique)) -join ', '))) | Out-Null
        }
    }
    if ($knownHosts.Count -gt 0) {
        $evidence.Add(('known ClickFix-abused host: {0}' -f ((@($knownHosts | ForEach-Object { '{0} (original {1}; {2})' -f $_.Label, $_.Original, $_.Reason } | Select-Object -Unique)) -join ', '))) | Out-Null
    }
    if ($knownHashNames.Count -gt 0) {
        $evidence.Add(('known ClickFix sideload DLL hash: {0}' -f ((@($knownHashNames | Select-Object -Unique)) -join ', '))) | Out-Null
    }
    if (-not $pairSignal -and $systemNames.Count -gt 0) {
        $evidence.Add(('unsigned DLL with a Windows system DLL name: {0}' -f ((@($systemNames | Select-Object -Unique)) -join ', '))) | Out-Null
    }

    if ($hasHigh) {
        $results.Add([pscustomobject]@{
            Rule     = 'SIDELOAD-STAGING'
            Severity = 'High'
            Title    = 'ClickFix DLL sideload staging folder'
            Detail   = 'This folder matches the 2026 ClickFix DLL-sideloading pattern (a signed host with an unsigned DLL in a staging folder, a known abused signed executable, or a known malicious DLL hash). Do not run anything from it.'
            Evidence = ($evidence -join '; ')
            Files    = $files
            Tier     = $tier
        }) | Out-Null
    } elseif ($pairSignal) {
        $results.Add([pscustomobject]@{
            Rule     = 'SIDELOAD-REVIEW'
            Severity = 'Medium'
            Title    = 'Possible DLL sideload pair worth checking'
            Detail   = 'A signed executable sits beside an unsigned DLL, but the folder name does not look like a staging folder. It may be a portable app or game mod; say no if you installed it.'
            Evidence = ($evidence -join '; ')
            Files    = $files
            Tier     = $tier
        }) | Out-Null
    } else {
        $results.Add([pscustomobject]@{
            Rule     = 'SIDELOAD-REVIEW'
            Severity = 'Medium'
            Title    = 'Unsigned Windows-named DLL in a user-writable folder'
            Detail   = 'An unsigned DLL has the same name as a Windows system DLL. It may be a leftover from a DLL-sideloading chain; say no if it belongs to a program you installed.'
            Evidence = ($evidence -join '; ')
            Files    = $files
            Tier     = $tier
        }) | Out-Null
    }

    return $results.ToArray()
}

function Test-SideloadStaging {
    param(
        [object[]]$Roots = $null,
        [object[]]$FolderData = $null,
        [string]$SystemDir = '',
        [string]$SystemDirX86 = '',
        [object[]]$Tasks = $null,
        [object[]]$RunValues = $null
    )

    Start-Check 'ClickFix DLL sideload staging'

    $folders = @()

    if ($null -ne $FolderData) {
        $folders = @($FolderData)
    } else {
        if ($null -eq $Roots) {
            $defaultRoots = New-Object System.Collections.ArrayList
            [void]$defaultRoots.Add(@{ Path = $env:TEMP; Depth = 2 })
            [void]$defaultRoots.Add(@{ Path = (Join-Path $env:SystemRoot 'Temp'); Depth = 2 })
            [void]$defaultRoots.Add(@{ Path = $env:PUBLIC; Depth = 2 })
            [void]$defaultRoots.Add(@{ Path = $env:ProgramData; Depth = 2 })
            [void]$defaultRoots.Add(@{ Path = (Join-Path $env:USERPROFILE 'Downloads'); Depth = 1 })
            [void]$defaultRoots.Add(@{ Path = $env:USERPROFILE; Depth = 0 })
            [void]$defaultRoots.Add(@{ Path = $env:LOCALAPPDATA; Depth = 0 })

            # One-off folders in the profile root, where the Deception.Pro
            # chain unpacked its trojanized client. Standard shell folders
            # and junctions are skipped so Desktop games and libraries are
            # not walked.
            $profilePath = [string]$env:USERPROFILE
            if ($profilePath -and (Test-Path -LiteralPath $profilePath -PathType Container)) {
                $knownPaths = @()
                foreach ($special in @('Desktop', 'DesktopDirectory', 'MyDocuments', 'MyPictures', 'MyMusic', 'MyVideos', 'Favorites', 'ApplicationData', 'LocalApplicationData', 'StartMenu', 'Startup', 'SendTo', 'Recent', 'Templates', 'Programs')) {
                    $known = ''
                    try { $known = [Environment]::GetFolderPath($special) } catch { $known = '' }
                    if ($known) { $knownPaths += $known.TrimEnd('\') }
                }
                $profileDirs = @()
                try { $profileDirs = @(Get-ChildItem -LiteralPath $profilePath -Directory -Force -ErrorAction SilentlyContinue) } catch { $profileDirs = @() }
                foreach ($dir in $profileDirs) {
                    if (($dir.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) { continue }
                    if ($script:SideloadStandardProfileNames -contains $dir.Name) { continue }
                    if ($dir.Name -like 'OneDrive*') { continue }
                    $full = $dir.FullName.TrimEnd('\')
                    $isKnown = $false
                    foreach ($known in $knownPaths) {
                        if ($full -ieq $known) { $isKnown = $true; break }
                    }
                    if ($isKnown) { continue }
                    [void]$defaultRoots.Add(@{ Path = $dir.FullName; Depth = 0 })
                }
            }
            $Roots = $defaultRoots.ToArray()
        }
        if (-not $SystemDir) { $SystemDir = Join-Path $env:SystemRoot 'System32' }
        if (-not $SystemDirX86) { $SystemDirX86 = Join-Path $env:SystemRoot 'SysWOW64' }

        $systemNames = @{}
        foreach ($dir in @($SystemDir, $SystemDirX86)) {
            if (-not $dir -or -not (Test-Path -LiteralPath $dir -PathType Container)) { continue }
            try {
                foreach ($item in @(Get-ChildItem -LiteralPath $dir -Filter '*.dll' -File -Force -ErrorAction SilentlyContinue)) {
                    $systemNames[$item.Name.ToLowerInvariant()] = $true
                }
            } catch { }
        }

        $seen = @{}
        $byFolder = @{}
        foreach ($root in @($Roots)) {
            if (-not $root) { continue }
            $rootPath = ''
            $rootDepth = 1
            if ($root -is [string]) {
                $rootPath = $root
            } else {
                try { $rootPath = [string]$root.Path } catch { $rootPath = '' }
                try { if ($null -ne $root.Depth) { $rootDepth = [int]$root.Depth } } catch { }
            }
            if (-not $rootPath -or -not (Test-Path -LiteralPath $rootPath -PathType Container)) { continue }
            if (Test-QuietPath $rootPath) { continue }

            $files = @()
            try {
                $files = @(Get-ChildItem -LiteralPath $rootPath -File -Recurse -Depth $rootDepth -Force -ErrorAction SilentlyContinue |
                    Where-Object { $_.Extension -ieq '.exe' -or $_.Extension -ieq '.dll' })
            } catch {
                $files = @()
            }

            foreach ($file in $files) {
                if (Test-QuietPath $file.FullName) { continue }
                if ($file.Name -ieq 'Update.exe') { continue }

                $key = $file.FullName.ToLowerInvariant()
                if ($seen.ContainsKey($key)) { continue }
                $seen[$key] = $true

                $folderKey = $file.DirectoryName.ToLowerInvariant()
                if (-not $byFolder.ContainsKey($folderKey)) {
                    $byFolder[$folderKey] = [pscustomobject]@{
                        Folder      = $file.DirectoryName
                        Executables = New-Object System.Collections.Generic.List[object]
                        Libraries   = New-Object System.Collections.Generic.List[object]
                    }
                }

                if ($file.Extension -ieq '.exe') {
                    $version = $null
                    try { $version = [Diagnostics.FileVersionInfo]::GetVersionInfo($file.FullName) } catch { }
                    $original = ''
                    $company = ''
                    if ($version) {
                        $original = [string]$version.OriginalFilename
                        $company = ([string]$version.CompanyName).Trim()
                    }
                    $byFolder[$folderKey].Executables.Add([pscustomobject]@{
                        Name             = $file.Name
                        Path             = $file.FullName
                        Signed           = (Test-IsSigned $file.FullName)
                        OriginalFilename = $original
                        Company          = $company
                    }) | Out-Null
                } else {
                    $signed = Test-IsSigned $file.FullName
                    $nameLower = $file.Name.ToLowerInvariant()
                    $hash = ''
                    if (-not $signed) { $hash = Get-FileSha256 $file.FullName }
                    $byFolder[$folderKey].Libraries.Add([pscustomobject]@{
                        Name       = $file.Name
                        Path       = $file.FullName
                        Signed     = $signed
                        SystemName = $systemNames.ContainsKey($nameLower)
                        Sha256     = $hash
                    }) | Out-Null
                }
            }
        }
        $folders = @($byFolder.Values)
    }

    foreach ($folder in @($folders)) {
        if (-not $folder) { continue }
        $folderPath = [string]$folder.Folder
        if (-not $folderPath) { continue }
        if (Test-QuietPath $folderPath) { continue }

        $executables = @($folder.Executables | ForEach-Object { $_ })
        $libraries = @($folder.Libraries | ForEach-Object { $_ })
        if ($executables.Count -eq 0 -and $libraries.Count -eq 0) { continue }

        $verdicts = @(Get-SideloadFolderVerdict -Folder $folderPath -Executables $executables -Libraries $libraries)
        foreach ($verdict in $verdicts) {
            if (-not $verdict) { continue }
            Add-Finding -Rule $verdict.Rule -Severity $verdict.Severity -Category 'Sideload' `
                -Title $verdict.Title -Target $folderPath `
                -Detail $verdict.Detail -Evidence $verdict.Evidence `
                -Data @{ Paths = $verdict.Files; Tier = $verdict.Tier }
        }
    }

    # Autorun values and scheduled tasks from the same reports. The paths and
    # value names are not added to the hosts block.
    if ($null -eq $RunValues) {
        $RunValues = @()
        $keys = @(
            'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run',
            'HKCU:\Software\Microsoft\Windows\CurrentVersion\RunOnce',
            'HKLM:\Software\Microsoft\Windows\CurrentVersion\Run',
            'HKLM:\Software\Microsoft\Windows\CurrentVersion\RunOnce',
            'HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run',
            'HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce',
            'HKCU:\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run',
            'HKLM:\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run'
        )
        foreach ($key in $keys) {
            if (-not (Test-Path -LiteralPath $key)) { continue }
            $item = $null
            try { $item = Get-Item -LiteralPath $key -ErrorAction Stop } catch { continue }
            foreach ($name in $item.GetValueNames()) {
                $value = [string]$item.GetValue($name)
                if (-not $value) { continue }
                $RunValues += [pscustomobject]@{ Key = $key; Name = $name; Value = $value }
            }
        }
    }

    foreach ($entry in @($RunValues)) {
        if (-not $entry) { continue }
        $keyName = [string]$entry.Key
        $valueName = [string]$entry.Name
        $value = [string]$entry.Value
        if (-not $valueName -or -not $value) { continue }

        $hit = ''
        if ($script:SideloadKnownPersistence -contains $valueName.ToLowerInvariant()) {
            $hit = ('known {0} persistence name from the 2026 ClickFix sideload reports' -f $valueName)
        }
        if (-not $hit) { $hit = Get-SideloadPathHit -Text $value }
        if (-not $hit) { continue }

        Add-Finding -Rule 'SIDELOAD-RUN' -Severity High -Category 'Sideload' `
            -Title 'Autorun value from a 2026 ClickFix DLL-sideload chain' `
            -Target ('{0} :: {1}' -f (Format-ShortPath $keyName), $valueName) `
            -Detail ('{0}' -f (Format-ShortPath $value)) `
            -Data @{ Path = [string]$entry.Key; Name = $valueName } `
            -Evidence $hit
    }

    if ($null -eq $Tasks) {
        $Tasks = @()
        try { $Tasks = @(Get-ScheduledTask -ErrorAction Stop) } catch { $Tasks = @() }
    }
    foreach ($task in @($Tasks)) {
        if (-not $task) { continue }
        $taskName = ''
        $taskPath = ''
        try { $taskName = [string]$task.TaskName; $taskPath = [string]$task.TaskPath } catch { }
        if (-not $taskName) { continue }

        $hit = ''
        if ($script:SideloadKnownPersistence -contains $taskName.ToLowerInvariant()) {
            $hit = ('known {0} task name from the 2026 ClickFix sideload reports' -f $taskName)
        }
        $shownLine = ''
        if (-not $hit) {
            $actions = @()
            try { $actions = @($task.Actions) } catch { $actions = @() }
            foreach ($action in $actions) {
                if (-not $action) { continue }
                $line = ('{0} {1}' -f $action.Execute, $action.Arguments).Trim()
                if (-not $line) { continue }
                $lineHit = Get-SideloadPathHit -Text $line
                if ($lineHit) { $hit = $lineHit; $shownLine = $line; break }
            }
        }
        if (-not $hit) { continue }

        $fullName = ('{0}{1}' -f $taskPath, $taskName)
        $detail = 'The task starts the sideload chain again.'
        if ($shownLine) { $detail = Format-ShortPath $shownLine }
        Add-Finding -Rule 'SIDELOAD-TASK' -Severity High -Category 'Sideload' `
            -Title 'Scheduled task from a 2026 ClickFix DLL-sideload chain' `
            -Target $fullName -Detail $detail -Evidence $hit
    }

    Stop-Check
}

#endregion

#region browser hijack guard

function Test-BrowserStoreUpdateUrl {
    param([string]$Url)

    if (-not $Url) { return $false }
    $uri = $null
    if (-not [Uri]::TryCreate($Url.Trim(), [UriKind]::Absolute, [ref]$uri)) { return $false }
    if ($uri.Scheme -ne 'https' -and $uri.Scheme -ne 'http') { return $false }

    $hostName = $uri.Host.ToLowerInvariant()
    if ($hostName -eq 'clients2.google.com') { return $true }
    if ($hostName -eq 'chrome.google.com') { return $true }
    if ($hostName -eq 'chromewebstore.google.com') { return $true }
    if ($hostName -eq 'edge.microsoft.com') { return $true }
    if ($hostName -eq 'microsoftedge.microsoft.com') { return $true }
    if ($hostName -eq 'addons.mozilla.org') { return $true }
    return $false
}

function Get-BrowserPolicyForceEntries {
    $policyBases = @(
        @{ Browser = 'Edge';     Base = 'SOFTWARE\Policies\Microsoft\Edge' },
        @{ Browser = 'Chrome';   Base = 'SOFTWARE\Policies\Google\Chrome' },
        @{ Browser = 'Brave';    Base = 'SOFTWARE\Policies\BraveSoftware\Brave' },
        @{ Browser = 'Chromium'; Base = 'SOFTWARE\Policies\Chromium' },
        @{ Browser = 'Vivaldi';  Base = 'SOFTWARE\Policies\Vivaldi' }
    )

    $entries = New-Object System.Collections.Generic.List[object]

    foreach ($browser in $policyBases) {
        foreach ($hive in @('HKEY_LOCAL_MACHINE', 'HKEY_CURRENT_USER')) {
            $forceKey = 'Registry::{0}\{1}\ExtensionInstallForcelist' -f $hive, $browser.Base
            $item = $null
            try { $item = Get-Item -LiteralPath $forceKey -ErrorAction Stop } catch { $item = $null }
            if ($item) {
                foreach ($name in @($item.GetValueNames())) {
                    if (-not $name) { continue }
                    $raw = [string]$item.GetValue($name)
                    if (-not $raw) { continue }
                    $parts = @($raw -split ';', 2)
                    $id = $parts[0].Trim()
                    if (-not $id) { continue }
                    $url = ''
                    if ($parts.Count -gt 1) { $url = $parts[1].Trim() }
                    $entries.Add([pscustomobject]@{
                        Browser     = $browser.Browser
                        Key         = $forceKey
                        ExtensionId = $id
                        UpdateUrl   = $url
                        Source      = 'ExtensionInstallForcelist'
                    }) | Out-Null
                }
            }

            $settingsKey = 'Registry::{0}\{1}\ExtensionSettings' -f $hive, $browser.Base
            $item = $null
            try { $item = Get-Item -LiteralPath $settingsKey -ErrorAction Stop } catch { $item = $null }
            if ($item) {
                $raw = [string]$item.GetValue('')
                if ($raw) {
                    try {
                        $json = $raw | ConvertFrom-Json
                        foreach ($prop in @($json.PSObject.Properties)) {
                            if (-not $prop.Name -or $prop.Name -eq '*') { continue }
                            $value = $prop.Value
                            if (-not $value) { continue }
                            if ([string]$value.installation_mode -ne 'force_installed') { continue }
                            $url = [string]$value.update_url
                            if (-not $url) { $url = [string]$value.install_url }
                            $entries.Add([pscustomobject]@{
                                Browser     = $browser.Browser
                                Key         = $settingsKey
                                ExtensionId = $prop.Name
                                UpdateUrl   = $url
                                Source      = 'ExtensionSettings'
                            }) | Out-Null
                        }
                    } catch { }
                }
            }
        }
    }

    return $entries.ToArray()
}

function Get-FirefoxPolicyForceEntries {
    param([string]$ProgramFiles = $env:ProgramFiles, [string]$ProgramFilesX86 = $null)

    if ($null -eq $ProgramFilesX86) {
        $ProgramFilesX86 = [Environment]::GetEnvironmentVariable('ProgramFiles(x86)')
    }

    $entries = New-Object System.Collections.Generic.List[object]
    $candidates = @()
    if ($ProgramFiles) { $candidates += (Join-Path $ProgramFiles 'Mozilla Firefox\distribution\policies.json') }
    if ($ProgramFilesX86) { $candidates += (Join-Path $ProgramFilesX86 'Mozilla Firefox\distribution\policies.json') }

    $seen = @{}
    foreach ($path in $candidates) {
        if (-not $path) { continue }
        $key = $path.ToLowerInvariant()
        if ($seen.ContainsKey($key)) { continue }
        $seen[$key] = $true
        if (-not (Test-Path -LiteralPath $path -PathType Leaf)) { continue }

        $raw = ''
        try { $raw = Get-Content -LiteralPath $path -Raw -Encoding UTF8 -ErrorAction Stop } catch { continue }
        if (-not $raw) { continue }
        $json = $null
        try { $json = $raw | ConvertFrom-Json } catch { continue }
        if (-not $json -or -not $json.policies) { continue }

        $extensions = $json.policies.Extensions
        if ($extensions) {
            foreach ($url in @($extensions.Install)) {
                if (-not $url) { continue }
                $entries.Add([pscustomobject]@{
                    Browser     = 'Firefox'
                    Key         = $path
                    ExtensionId = 'Extensions.Install'
                    UpdateUrl   = [string]$url
                    Source      = 'Extensions.Install'
                }) | Out-Null
            }
        }

        $settings = $json.policies.ExtensionSettings
        if ($settings) {
            foreach ($prop in @($settings.PSObject.Properties)) {
                if (-not $prop.Name -or $prop.Name -eq '*') { continue }
                $value = $prop.Value
                if (-not $value) { continue }
                if ([string]$value.installation_mode -ne 'force_installed') { continue }
                $url = [string]$value.install_url
                if (-not $url) { $url = [string]$value.update_url }
                $entries.Add([pscustomobject]@{
                    Browser     = 'Firefox'
                    Key         = $path
                    ExtensionId = $prop.Name
                    UpdateUrl   = $url
                    Source      = 'ExtensionSettings'
                }) | Out-Null
            }
        }
    }

    return $entries.ToArray()
}

function Get-BrowserLaunchFlags {
    param([string]$CommandLine)

    $loadFlags = New-Object System.Collections.Generic.List[string]
    $debugFlags = New-Object System.Collections.Generic.List[string]
    $tempPath = $false
    if (-not $CommandLine) {
        return [pscustomobject]@{ LoadFlags = $loadFlags.ToArray(); DebugFlags = $debugFlags.ToArray(); TempPath = $false }
    }

    $loadPattern = '(?i)--(load-extension|disable-extensions-except)(?:=|\s+)(?:"([^"]+)"|''([^'']+)''|([^\s"]+))'
    foreach ($match in [regex]::Matches($CommandLine, $loadPattern)) {
        $flagName = '--' + $match.Groups[1].Value.ToLowerInvariant()
        $value = $match.Groups[2].Value
        if (-not $value) { $value = $match.Groups[3].Value }
        if (-not $value) { $value = $match.Groups[4].Value }
        if (-not $value) { continue }
        $loadFlags.Add(('{0}={1}' -f $flagName, $value)) | Out-Null
        if ($value -match '(?i)\\(temp|downloads)\\') { $tempPath = $true }
    }

    $debugPattern = '(?i)--remote-debugging-(?:port(?:=\d+|\s+\d+)?|pipe)'
    foreach ($match in [regex]::Matches($CommandLine, $debugPattern)) {
        $debugFlags.Add($match.Value) | Out-Null
    }

    return [pscustomobject]@{
        LoadFlags  = $loadFlags.ToArray()
        DebugFlags = $debugFlags.ToArray()
        TempPath   = $tempPath
    }
}

function Find-BrowserExtensionFamilyHit {
    param([string]$Directory = '', [string]$NameHint = '')

    $parts = New-Object System.Collections.Generic.List[string]
    if ($NameHint) { $parts.Add($NameHint) }
    if ($Directory) {
        $leaf = Split-Path -Leaf $Directory
        if ($leaf) { $parts.Add($leaf) }
        $manifestPath = Join-Path $Directory 'manifest.json'
        if (Test-Path -LiteralPath $manifestPath -PathType Leaf) {
            $manifest = Get-TextHead -Path $manifestPath -Bytes 65536
            if ($manifest) { $parts.Add($manifest) }
        }
    }

    $meta = ($parts -join "`n").ToLowerInvariant()
    if ($meta) {
        for ($index = 0; $index -lt $script:BrowserExtensionNeedlesLower.Count; $index++) {
            if ($meta.Contains($script:BrowserExtensionNeedlesLower[$index])) {
                return ('manifest or name matched "{0}"' -f $script:BrowserExtensionNeedles[$index])
            }
        }
    }

    if ($Directory -and (Test-Path -LiteralPath $Directory -PathType Container)) {
        $files = @()
        try {
            $files = @(Get-ChildItem -LiteralPath $Directory -Filter '*.js' -File -Recurse -Depth 2 -ErrorAction SilentlyContinue | Select-Object -First 40)
        } catch {
            $files = @()
        }
        foreach ($file in $files) {
            if ($file.Length -le 0) { continue }
            $text = Get-TextEdges -Path $file.FullName -Bytes 131072
            if (-not $text) { continue }
            $lower = $text.ToLowerInvariant()
            for ($index = 0; $index -lt $script:BrowserExtensionNeedlesLower.Count; $index++) {
                if ($lower.Contains($script:BrowserExtensionNeedlesLower[$index])) {
                    return ('code matched "{0}"' -f $script:BrowserExtensionNeedles[$index])
                }
            }
        }
    }

    return ''
}

function Get-ExtensionRemedyData {
    param([string]$Path, [string]$Hit)

    # Chromium keeps every version in its own folder below the extension ID.
    # The ID folder goes, or the browser falls back to an older version.
    $data = @{}
    if ($Path -match '(?i)^(.+\\Extensions\\[a-p]{32})\\[^\\]+\\?$') { $data.Paths = @($Matches[1]) }
    elseif ($Path) { $data.Paths = @($Path) }
    # Ad blockers and security add-ons from a store can carry lists of bad
    # domains in their code. A name or manifest match needs no such doubt.
    if ($Hit -like 'code matched*' -and $Path) {
        $manifest = Get-TextHead -Path (Join-Path $Path 'manifest.json') -Bytes 65536
        if ($manifest -match '"update_url"\s*:\s*"([^"]+)"' -and (Test-BrowserStoreUpdateUrl -Url $Matches[1])) { $data.Tier = 'Review' }
    }
    return $data
}

function Get-BrowserShortcutEntries {
    param([string[]]$Roots = @())

    $seenRoots = @{}
    $shell = $null
    try { $shell = New-Object -ComObject WScript.Shell } catch { return @() }
    $results = New-Object System.Collections.Generic.List[object]

    try {
        foreach ($root in $Roots) {
            if (-not $root) { continue }
            if (-not (Test-Path -LiteralPath $root -PathType Container)) { continue }
            $key = $root.TrimEnd('\').ToLowerInvariant()
            if ($seenRoots.ContainsKey($key)) { continue }
            $seenRoots[$key] = $true

            $links = @()
            try {
                $links = @(Get-ChildItem -LiteralPath $root -Filter '*.lnk' -File -Recurse -ErrorAction SilentlyContinue | Select-Object -First 500)
            } catch {
                $links = @()
            }

            foreach ($link in $links) {
                $targetPath = ''
                $arguments = ''
                try {
                    $shortcut = $shell.CreateShortcut($link.FullName)
                    $targetPath = [string]$shortcut.TargetPath
                    $arguments = [string]$shortcut.Arguments
                } catch {
                    continue
                }
                if (-not $targetPath) { continue }
                $leaf = (Split-Path -Leaf $targetPath).ToLowerInvariant()
                if ($script:BrowserExecutables -notcontains $leaf) { continue }
                $results.Add([pscustomobject]@{
                    Path       = $link.FullName
                    TargetPath = $targetPath
                    Arguments  = $arguments
                }) | Out-Null
            }
        }
    } finally {
        if ($shell) {
            try { [void][Runtime.InteropServices.Marshal]::FinalReleaseComObject($shell) } catch { }
        }
    }

    return $results.ToArray()
}

function Test-BrowserHijack {
    param(
        [string]$LocalAppData = $env:LOCALAPPDATA,
        [string]$AppData = $env:APPDATA,
        [string]$ProgramFiles = $env:ProgramFiles,
        [string]$ProgramFilesX86 = $null,
        [object[]]$PolicyEntries = $null,
        [object[]]$Processes = $null,
        [string[]]$ShortcutRoots = $null
    )

    Start-Check 'Browser extensions and launch guard'

    if ($null -eq $PolicyEntries) {
        $PolicyEntries = @(Get-BrowserPolicyForceEntries) + @(Get-FirefoxPolicyForceEntries -ProgramFiles $ProgramFiles -ProgramFilesX86 $ProgramFilesX86)
    }

    foreach ($entry in $PolicyEntries) {
        if (-not $entry) { continue }
        $url = [string]$entry.UpdateUrl
        $severity = 'Medium'
        if ($url -and -not (Test-BrowserStoreUpdateUrl -Url $url)) { $severity = 'High' }

        $target = '{0} policy :: {1}' -f [string]$entry.Browser, [string]$entry.ExtensionId
        if ($entry.Browser -eq 'Firefox' -and $entry.Source -eq 'Extensions.Install') {
            $target = 'Firefox policy :: ' + $url
        }
        $shownUrl = 'none'
        if ($url) { $shownUrl = $url }

        Add-Finding -Rule 'BROWSER-FORCED-EXT' -Severity $severity -Category 'Browser' `
            -Title 'Browser extension force-installed by policy' -Target $target `
            -Detail ('{0} under {1}; update URL: {2}. Say no if you or your administrator set this policy.' -f $entry.Source, (Format-ShortPath ([string]$entry.Key)), $shownUrl) `
            -Evidence ('{0}: {1} -> {2}' -f $entry.Source, $entry.ExtensionId, $shownUrl) `
            -Data @{ Key = [string]$entry.Key; Id = [string]$entry.ExtensionId; Url = $url; Source = [string]$entry.Source; Browser = [string]$entry.Browser }
    }

    $chromium = @()
    if ($LocalAppData) {
        $chromium = @(
            @{ Name = 'Edge';     Path = (Join-Path $LocalAppData 'Microsoft\Edge\User Data') },
            @{ Name = 'Chrome';   Path = (Join-Path $LocalAppData 'Google\Chrome\User Data') },
            @{ Name = 'Brave';    Path = (Join-Path $LocalAppData 'BraveSoftware\Brave-Browser\User Data') },
            @{ Name = 'Chromium'; Path = (Join-Path $LocalAppData 'Chromium\User Data') },
            @{ Name = 'Vivaldi';  Path = (Join-Path $LocalAppData 'Vivaldi\User Data') }
        )
    }

    foreach ($browser in $chromium) {
        if (-not (Test-Path -LiteralPath $browser.Path)) { continue }
        if (Test-QuietPath $browser.Path) { continue }

        $profiles = @()
        try { $profiles = @(Get-ChildItem -LiteralPath $browser.Path -Directory -Force -ErrorAction SilentlyContinue) } catch { $profiles = @() }

        foreach ($profile in $profiles) {
            $profilePath = $profile.FullName
            $settingsSeen = @{}
            $familySeen = @{}

            foreach ($prefName in @('Secure Preferences', 'Preferences')) {
                $prefPath = Join-Path $profilePath $prefName
                if (-not (Test-Path -LiteralPath $prefPath -PathType Leaf)) { continue }

                $raw = ''
                try { $raw = Get-Content -LiteralPath $prefPath -Raw -Encoding UTF8 -ErrorAction Stop } catch { continue }
                if (-not $raw) { continue }

                $prefs = $null
                try { $prefs = $raw | ConvertFrom-Json } catch { continue }
                if (-not $prefs -or -not $prefs.extensions -or -not $prefs.extensions.settings) { continue }

                foreach ($prop in @($prefs.extensions.settings.PSObject.Properties)) {
                    $id = [string]$prop.Name
                    if (-not $id -or $settingsSeen.ContainsKey($id)) { continue }
                    $settingsSeen[$id] = $true
                    $setting = $prop.Value
                    if (-not $setting) { continue }

                    $name = ''
                    $description = ''
                    $updateUrl = ''
                    $homepage = ''
                    if ($setting.manifest) {
                        if ($setting.manifest.name) { $name = [string]$setting.manifest.name }
                        if ($setting.manifest.description) { $description = [string]$setting.manifest.description }
                        if ($setting.manifest.update_url) { $updateUrl = [string]$setting.manifest.update_url }
                        if ($setting.manifest.homepage_url) { $homepage = [string]$setting.manifest.homepage_url }
                    }

                    $location = -1
                    try { if ($null -ne $setting.location) { $location = [int]$setting.location } } catch { $location = -1 }
                    $extPath = [string]$setting.path
                    # Installed extensions are stored relative to the profile.
                    if ($extPath -and $extPath -notmatch '^[A-Za-z]:|^\\\\') { $extPath = Join-Path $profilePath ('Extensions\' + $extPath) }
                    $profileNorm = $profilePath.TrimEnd('\').ToLowerInvariant()
                    $extNorm = $extPath.TrimEnd('\').ToLowerInvariant()
                    $insideProfile = $extNorm.Length -gt 0 -and $extNorm.StartsWith($profileNorm + '\')
                    $fromTemp = (-not $insideProfile) -and ($extPath -match '(?i)\\(temp|downloads)\\')

                    if ($location -eq 4 -or $location -eq 8 -or $fromTemp) {
                        $why = @()
                        if ($location -eq 4) { $why += 'unpacked (developer mode)' }
                        elseif ($location -eq 8) { $why += 'loaded from the command line' }
                        if ($fromTemp) { $why += 'path is in a temporary or download folder' }

                        $label = $id
                        if ($name) { $label = '{0} ({1})' -f $name, $id }
                        $target = $extPath
                        if (-not $target) { $target = '{0} extension {1}' -f $browser.Name, $id }
                        $evidenceText = 'location {0}' -f $location
                        if ($extPath) { $evidenceText += ', path ' + (Format-ShortPath $extPath) }

                        Add-Finding -Rule 'BROWSER-EXT-UNPACKED' -Severity Medium -Category 'Browser' `
                            -Title 'Unpacked or loose browser extension' -Target $target `
                            -Detail ('{0} extension {1}: {2}. Say no if you loaded it yourself.' -f $browser.Name, $label, ($why -join '; ')) `
                            -Evidence $evidenceText
                    }

                    if (-not $familySeen.ContainsKey($id)) {
                        $meta = @($id, $name, $description, $updateUrl, $homepage) -join "`n"
                        $hit = Find-BrowserExtensionFamilyHit -Directory $extPath -NameHint $meta
                        if ($hit) {
                            $familySeen[$id] = $true
                            $label = $id
                            if ($name) { $label = '{0} ({1})' -f $name, $id }
                            $target = $extPath
                            if (-not $target) { $target = '{0} extension {1}' -f $browser.Name, $id }
                            Add-Finding -Rule 'BROWSER-EXT-FAMILY' -Severity High -Category 'Browser' `
                                -Title 'Info-stealing browser extension' -Target $target `
                                -Detail ('{0} extension {1} matches the 2026 malware family. After the cleanup, change passwords and revoke sessions from a clean device. If browser sync brings it back, remove it on the Extensions page.' -f $browser.Name, $label) `
                                -Data (Get-ExtensionRemedyData -Path $extPath -Hit $hit) -Evidence $hit
                        }
                    }
                }
            }

            $extRoot = Join-Path $profilePath 'Extensions'
            if (Test-Path -LiteralPath $extRoot -PathType Container) {
                $idDirs = @()
                try { $idDirs = @(Get-ChildItem -LiteralPath $extRoot -Directory -Force -ErrorAction SilentlyContinue) } catch { $idDirs = @() }
                foreach ($idDir in $idDirs) {
                    $id = $idDir.Name
                    if ($familySeen.ContainsKey($id)) { continue }
                    $verDirs = @()
                    try { $verDirs = @(Get-ChildItem -LiteralPath $idDir.FullName -Directory -Force -ErrorAction SilentlyContinue) } catch { $verDirs = @() }
                    foreach ($verDir in $verDirs) {
                        $hit = Find-BrowserExtensionFamilyHit -Directory $verDir.FullName
                        if (-not $hit) { continue }
                        $familySeen[$id] = $true
                        Add-Finding -Rule 'BROWSER-EXT-FAMILY' -Severity High -Category 'Browser' `
                            -Title 'Info-stealing browser extension' -Target $verDir.FullName `
                            -Detail ('{0} extension {1} matches the 2026 malware family. After the cleanup, change passwords and revoke sessions from a clean device. If browser sync brings it back, remove it on the Extensions page.' -f $browser.Name, $id) `
                            -Data (Get-ExtensionRemedyData -Path $verDir.FullName -Hit $hit) -Evidence $hit
                        break
                    }
                }
            }
        }
    }

    if ($AppData) {
        $ffRoot = Join-Path $AppData 'Mozilla\Firefox\Profiles'
        if (Test-Path -LiteralPath $ffRoot -PathType Container) {
            $ffProfiles = @()
            try { $ffProfiles = @(Get-ChildItem -LiteralPath $ffRoot -Directory -Force -ErrorAction SilentlyContinue) } catch { $ffProfiles = @() }

            foreach ($profile in $ffProfiles) {
                $profilePath = $profile.FullName
                $ffSeen = @{}
                $addonFile = Join-Path $profilePath 'extensions.json'

                if (Test-Path -LiteralPath $addonFile -PathType Leaf) {
                    $raw = ''
                    try { $raw = Get-Content -LiteralPath $addonFile -Raw -Encoding UTF8 -ErrorAction Stop } catch { $raw = '' }
                    $addonsJson = $null
                    if ($raw) { try { $addonsJson = $raw | ConvertFrom-Json } catch { $addonsJson = $null } }

                    if ($addonsJson) {
                        foreach ($addon in @($addonsJson.addons)) {
                            if (-not $addon) { continue }
                            $id = [string]$addon.id
                            $path = [string]$addon.path
                            $location = [string]$addon.location
                            $name = ''
                            if ($addon.defaultLocale -and $addon.defaultLocale.name) { $name = [string]$addon.defaultLocale.name }
                            if (-not $name -and $addon.name) { $name = [string]$addon.name }
                            $active = $true
                            if ($null -ne $addon.active) { $active = [bool]$addon.active }

                            $ffProfileNorm = $profilePath.TrimEnd('\').ToLowerInvariant()
                            $ffPathNorm = $path.TrimEnd('\').ToLowerInvariant()
                            $ffInsideProfile = $ffPathNorm.Length -gt 0 -and $ffPathNorm.StartsWith($ffProfileNorm + '\')
                            $ffOutsideTemp = (-not $ffInsideProfile) -and ($path -match '(?i)\\(temp|downloads)\\')
                            $loose = $active -and ($location -eq 'app-temporary' -or $ffOutsideTemp)
                            if ($loose) {
                                $target = $path
                                if (-not $target) { $target = 'Firefox add-on ' + $id }
                                $label = $id
                                if ($name) { $label = '{0} ({1})' -f $name, $id }
                                $where = $location
                                if (-not $where) { $where = 'a temporary path' }

                                Add-Finding -Rule 'BROWSER-EXT-UNPACKED' -Severity Medium -Category 'Browser' `
                                    -Title 'Temporary or loose Firefox add-on' -Target $target `
                                    -Detail ('Firefox add-on {0} was loaded from {1}. Say no if you loaded it yourself.' -f $label, $where) `
                                    -Evidence ('location {0}, path {1}' -f $location, (Format-ShortPath $path))
                            }

                            if ($id -and -not $ffSeen.ContainsKey($id)) {
                                $meta = @($id, $name, [string]$addon.version, $location) -join "`n"
                                $hit = Find-BrowserExtensionFamilyHit -NameHint $meta
                                if ($path -and (Test-Path -LiteralPath $path -PathType Container)) {
                                    $dirHit = Find-BrowserExtensionFamilyHit -Directory $path
                                    if ($dirHit) { $hit = $dirHit }
                                }
                                if ($hit) {
                                    $ffSeen[$id] = $true
                                    $label = $id
                                    if ($name) { $label = '{0} ({1})' -f $name, $id }
                                    $target = $path
                                    if (-not $target) { $target = 'Firefox add-on ' + $id }
                                    Add-Finding -Rule 'BROWSER-EXT-FAMILY' -Severity High -Category 'Browser' `
                                        -Title 'Info-stealing browser extension' -Target $target `
                                        -Detail ('Firefox add-on {0} matches the 2026 malware family. After the cleanup, change passwords and revoke sessions from a clean device.' -f $label) `
                                        -Data (Get-ExtensionRemedyData -Path $path -Hit $hit) -Evidence $hit
                                }
                            }
                        }
                    }
                }

                $ffExtDir = Join-Path $profilePath 'extensions'
                if (Test-Path -LiteralPath $ffExtDir -PathType Container) {
                    $ffDirs = @()
                    try { $ffDirs = @(Get-ChildItem -LiteralPath $ffExtDir -Directory -Force -ErrorAction SilentlyContinue) } catch { $ffDirs = @() }
                    foreach ($dir in $ffDirs) {
                        if ($ffSeen.ContainsKey($dir.Name)) { continue }
                        $hit = Find-BrowserExtensionFamilyHit -Directory $dir.FullName
                        if (-not $hit) { continue }
                        $ffSeen[$dir.Name] = $true
                        Add-Finding -Rule 'BROWSER-EXT-FAMILY' -Severity High -Category 'Browser' `
                            -Title 'Info-stealing browser extension' -Target $dir.FullName `
                            -Detail ('Firefox add-on {0} matches the 2026 malware family. After the cleanup, change passwords and revoke sessions from a clean device.' -f $dir.Name) `
                            -Data (Get-ExtensionRemedyData -Path $dir.FullName -Hit $hit) -Evidence $hit
                    }
                }
            }
        }
    }

    if ($null -eq $Processes) {
        $Processes = @()
        try {
            $Processes = @(Get-CimInstance -ClassName Win32_Process -ErrorAction Stop |
                Where-Object { $_.Name -and ($script:BrowserExecutables -contains ([string]$_.Name).ToLowerInvariant()) } |
                ForEach-Object {
                    [pscustomobject]@{
                        Name        = [string]$_.Name
                        ProcessId   = $_.ProcessId
                        CommandLine = [string]$_.CommandLine
                    }
                })
        } catch {
            $Processes = @()
        }
    }

    foreach ($process in $Processes) {
        if (-not $process) { continue }
        $commandLine = [string]$process.CommandLine
        if (-not $commandLine) { continue }
        $risks = Get-BrowserLaunchFlags -CommandLine $commandLine
        if ($risks.LoadFlags.Count -eq 0 -and $risks.DebugFlags.Count -eq 0) { continue }

        $flags = @($risks.LoadFlags + $risks.DebugFlags)
        $severity = 'Medium'
        if ($risks.TempPath) { $severity = 'High' }

        $title = 'Running browser has remote debugging enabled'
        $detail = 'Any program on this PC can read the open pages through this. Say no if you use it for development.'
        if ($risks.LoadFlags.Count -gt 0) {
            $title = 'Running browser has an extension load flag'
            $detail = 'Say no if you load this extension yourself for development.'
            if ($risks.TempPath) {
                $detail = 'An extension is loaded from a temporary or download folder. ' + $detail
            }
        }

        Add-Finding -Rule 'BROWSER-LAUNCH-FLAG' -Severity $severity -Category 'Browser' `
            -Title $title -Target ('{0} (PID {1})' -f [string]$process.Name, $process.ProcessId) `
            -Detail $detail -Evidence ($flags -join ' ')
    }

    $roots = @()
    if ($null -eq $ShortcutRoots) {
        foreach ($folder in @(
            [Environment]::GetFolderPath('StartMenu'),
            [Environment]::GetFolderPath('CommonStartMenu')
        )) {
            if ($folder) { $roots += (Join-Path $folder 'Programs') }
        }
        if ($AppData) {
            $roots += (Join-Path $AppData 'Microsoft\Internet Explorer\Quick Launch\User Pinned\TaskBar')
        }
    } else {
        $roots = @($ShortcutRoots)
    }

    $links = @()
    if ($roots.Count -gt 0) {
        $links = @(Get-BrowserShortcutEntries -Roots $roots)
    }

    foreach ($link in $links) {
        if (-not $link) { continue }
        $arguments = [string]$link.Arguments
        if (-not $arguments) { continue }
        $risks = Get-BrowserLaunchFlags -CommandLine $arguments
        if ($risks.LoadFlags.Count -eq 0 -and $risks.DebugFlags.Count -eq 0) { continue }

        $flags = @($risks.LoadFlags + $risks.DebugFlags)
        $severity = 'Medium'
        if ($risks.TempPath) { $severity = 'High' }

        $title = 'Browser shortcut enables remote debugging'
        if ($risks.LoadFlags.Count -gt 0) {
            $title = 'Browser shortcut has an extension load flag'
            if ($risks.TempPath) { $title = 'Browser shortcut loads an extension from a temporary folder' }
        }
        $leaf = Split-Path -Leaf ([string]$link.TargetPath)
        Add-Finding -Rule 'BROWSER-LAUNCH-FLAG' -Severity $severity -Category 'Browser' `
            -Title $title -Target ([string]$link.Path) `
            -Detail ('Shortcut starts {0} with {1}. The flag goes and the shortcut stays.' -f $leaf, ($flags -join ' ')) `
            -Evidence ($flags -join ' ')
    }

    Stop-Check
}

#endregion

function Test-SourceInfection {
    param([string]$SdkRoot = '', [string[]]$ProjectDirs = $null)

    Start-Check 'Source-code infection'

    if (-not $PSBoundParameters.ContainsKey('SdkRoot')) {
        try {
            $props = Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows Kits\Installed Roots' -ErrorAction Stop
            $SdkRoot = [string]$props.KitsRoot10
        } catch {
            $SdkRoot = ''
        }
    }

    if ($SdkRoot) {
        $include = Join-Path $SdkRoot 'Include'
        if (Test-Path -LiteralPath $include) {
            $headers = @()
            try {
                $headers = @(Get-ChildItem -LiteralPath $include -File -Recurse -Depth 3 -Filter 'windows.h' -ErrorAction SilentlyContinue)
            } catch {
                $headers = @()
            }

            foreach ($header in $headers) {
                if (Test-QuietPath $header.FullName) { continue }
                $text = Get-TextHead -Path $header.FullName -Bytes 131072
                if ($text -match '(?i)namespace\s+VccLibaries') {
                    Add-Finding -Rule 'SOURCE-SDK' -Severity High -Category Source `
                        -Title 'Windows SDK header was infected' -Target $header.FullName `
                        -Detail 'windows.h carries injected code (VccLibaries). After the cleanup, repair the Windows SDK from the Visual Studio installer before building again.'
                }
            }
        }
    }

    if ($null -eq $ProjectDirs) {
        $ProjectDirs = @()
        if ($env:USERPROFILE) {
            foreach ($sub in @('source', 'Documents', 'Desktop', 'Downloads', 'projects')) {
                $candidate = Join-Path $env:USERPROFILE $sub
                if (Test-Path -LiteralPath $candidate) { $ProjectDirs += $candidate }
            }
        }
        foreach ($candidate in @('C:\Projects', 'C:\Users\Public')) {
            if (Test-Path -LiteralPath $candidate) { $ProjectDirs += $candidate }
        }
        if ($env:LOCALAPPDATA) {
            $candidate = Join-Path $env:LOCALAPPDATA 'Programs'
            if (Test-Path -LiteralPath $candidate) { $ProjectDirs += $candidate }
        }
    }

    $markerPattern = ('(?i)(' + [regex]::Escape($script:FamilyMarkers[0]) + '|' +
        [regex]::Escape($script:FamilyMarkers[1]) + '|' +
        [regex]::Escape($script:KnownC2Domains[0]) + '|VccLibaries|Luckyware|PFNMX_|PFNX_)')

    $seen = @{}
    foreach ($dir in $ProjectDirs) {
        if (-not $dir -or -not (Test-Path -LiteralPath $dir)) { continue }
        if (Test-QuietPath $dir) { continue }

        $projects = @()
        try {
            $projects = @(Get-ChildItem -LiteralPath $dir -File -Recurse -Depth 6 -Filter '*.vcxproj' -ErrorAction SilentlyContinue)
        } catch {
            $projects = @()
        }

        foreach ($project in $projects) {
            if (Test-QuietPath $project.FullName) { continue }
            $key = $project.FullName.ToLowerInvariant()
            if ($seen.ContainsKey($key)) { continue }
            $seen[$key] = $true

            $text = Get-TextHead -Path $project.FullName -Bytes 131072
            $event = [regex]::Match($text, '(?is)<PreBuildEvent[^>]*>(.*?)</PreBuildEvent>')
            if (-not $event.Success) { continue }
            $body = $event.Groups[1].Value

            $bad = $body -match $markerPattern
            if (-not $bad) {
                $bad = $body -match '(?i)powershell[^<]{0,120}(-enc(odedcommand)?\b|-w(indowstyle)?\s+h\b|DownloadString|DownloadFile|FromBase64String|Invoke-Expression|\biex\b)'
            }
            if (-not $bad) { continue }

            Add-Finding -Rule 'SOURCE-VCXPROJ' -Severity High -Category Source `
                -Title 'Visual Studio project runs a known scam command' -Target $project.FullName `
                -Detail 'the PreBuildEvent carries a known indicator or a hidden download. The tool empties that command and leaves the rest of the project alone.'
        }

        $images = @()
        try {
            $images = @(Get-ChildItem -LiteralPath $dir -File -Recurse -Depth 6 -Filter 'imgui_impl_win32.cpp' -ErrorAction SilentlyContinue)
        } catch {
            $images = @()
        }

        foreach ($source in $images) {
            if (Test-QuietPath $source.FullName) { continue }
            $key = $source.FullName.ToLowerInvariant()
            if ($seen.ContainsKey($key)) { continue }
            $seen[$key] = $true

            $text = Get-TextHead -Path $source.FullName -Bytes 131072
            if ($text -match '(?i)(VccLibaries|i-like\.boats)') {
                Add-Finding -Rule 'SOURCE-IMGUI' -Severity High -Category Source `
                    -Title 'ImGui source file was infected' -Target $source.FullName `
                    -Detail 'imgui_impl_win32.cpp contains injected loader code. Restore the file from a clean copy.'
            }
        }
    }

    Stop-Check
}

function Test-JavaSideload {
    param([string]$TempDir = '')

    Start-Check 'Java sideload staging'

    if (-not $TempDir) { $TempDir = $env:TEMP }
    if (-not $TempDir -or -not (Test-Path -LiteralPath $TempDir)) {
        Stop-Check
        return
    }

    $directories = @()
    try {
        $directories = @(Get-ChildItem -LiteralPath $TempDir -Directory -Force -ErrorAction Stop)
    } catch {
        $directories = @()
    }

    foreach ($directory in $directories) {
        if (Test-QuietPath $directory.FullName) { continue }
        if ($directory.Name -notmatch $script:JliStagingPattern) { continue }

        $jli = Join-Path $directory.FullName 'jli.dll'
        if (-not (Test-Path -LiteralPath $jli)) { continue }

        $hash = Get-FileSha256 $jli
        $known = ($hash -and $script:JliKnownHashes.ContainsKey($hash))
        $signed = Test-IsSigned $jli

        $siblings = @()
        try {
            $siblings = @(Get-ChildItem -LiteralPath $directory.FullName -File -Force -ErrorAction SilentlyContinue |
                Where-Object { $_.Name -ne 'jli.dll' } | Select-Object -ExpandProperty Name)
        } catch {
            $siblings = @()
        }

        $siblingText = ''
        if ($siblings.Count -gt 0) {
            $siblingText = '; other files: ' + ((@($siblings | Select-Object -First 6)) -join ', ')
        }

        $peName = ''
        $edges = Get-TextEdges -Path $jli -Bytes 262144
        if ($edges) {
            $lower = $edges.ToLowerInvariant()
            if ($lower.Contains('loader.dll') -and $lower.Contains('jli_launch')) {
                $peName = '; internal PE name loader.dll'
            }
        }

        $context = 'unsigned DLL in a temp update-style folder'
        if ($known) { $context = 'known fake jli.dll hash (' + $script:JliKnownHashes[$hash] + ')' }
        elseif ($signed) { $context = 'signed DLL in a temp update-style folder' }

        if ($known -or -not $signed) {
            Add-Finding -Rule 'JLI-SIDELOAD' -Severity High -Category File `
                -Title 'Fake Java runtime DLL in a temp staging folder' -Target $jli `
                -Detail ($context + $peName + $siblingText) -Sha256 $hash `
                -Removable -Action 'Quarantine' -ActionLabel 'move the fake DLL to quarantine'
        } else {
            Add-Finding -Rule 'JLI-REVIEW' -Severity Medium -Category File `
                -Title 'Java runtime DLL in a temp update-style folder' -Target $jli `
                -Detail ($context + $peName + $siblingText + '; review before removing') -Sha256 $hash
        }

        $contextFiles = @($siblings | Where-Object { $_ -match '(?i)\.(exe|dll|bat|cmd|ps1|js|vbs|scr)$' })
        if ($contextFiles.Count -gt 0) {
            $data = @{}
            if ($known -or -not $signed) { $data.Tier = 'Fix' }
            Add-Finding -Rule 'JLI-CONTEXT' -Severity Medium -Category File `
                -Title 'Other files in the fake Java staging folder' -Target $directory.FullName `
                -Detail ('Do not run these: ' + (($contextFiles | Select-Object -First 6) -join ', ')) -Data $data
        }
    }

    Stop-Check
}

function Test-DeepSweep {
    Start-Check 'Deep sweep'

    # This runs on every scan. There is no separate deep mode to remember: if
    # a check is worth doing, it should happen every time.
    $roots = @(
        @{ Path = $env:USERPROFILE;                     Depth = 0 },
        @{ Path = $env:ProgramData;                     Depth = 0 },
        @{ Path = (Join-Path $env:SystemRoot 'Temp');   Depth = 0 },
        @{ Path = $env:PUBLIC;                          Depth = 0 }
    )

    # Other fixed drives get a shallow look. Crawling a 4 TB game drive for
    # one file is a waste of an afternoon, but a copy in D:\Downloads is not.
    try {
        foreach ($drive in @(Get-PSDrive -PSProvider FileSystem -ErrorAction SilentlyContinue)) {
            if ($drive.Root -notmatch '^[A-Za-z]:\\$') { continue }
            if ($drive.Root -ieq ($env:SystemDrive + '\')) { continue }
            $roots += @{ Path = $drive.Root; Depth = 2 }
        }
    } catch { }

    $seen = @{}

    foreach ($root in $roots) {
        if (-not $root.Path -or -not (Test-Path -LiteralPath $root.Path)) { continue }
        if (Test-QuietPath $root.Path) { continue }

        $files = @()
        try {
            $options = @{
                LiteralPath   = $root.Path
                File          = $true
                Force         = $true
                Recurse       = $true
                ErrorAction   = 'SilentlyContinue'
            }
            if ($root.Depth -gt 0) { $options.Depth = $root.Depth }

            $files = @(Get-ChildItem @options |
                Where-Object { $script:KnownSizes -contains $_.Length -or $_.Name -match '(?i)^AdobeARM\.(exe|vbs)$' })
        } catch {
            continue
        }

        foreach ($file in $files) {
            if (Test-QuietPath $file.FullName) { continue }
            if ($seen.ContainsKey($file.FullName)) { continue }
            $seen[$file.FullName] = $true

            $hash = Get-FileSha256 $file.FullName
            $known = $script:KnownHashes.ContainsKey($hash)
            $sizeMatch = $script:KnownSizes -contains $file.Length

            if (-not ($known -or $sizeMatch)) { continue }

            # A targeted check may already have this file. One entry is enough.
            $duplicate = $false
            foreach ($finding in $script:Findings) {
                if ($finding.Target -eq $file.FullName) { $duplicate = $true; break }
            }
            if ($duplicate) { continue }

            $detail = ('{0}, found by size' -f (Format-Size $file.Length))
            if ($known) { $detail = 'known sample: ' + $script:KnownHashes[$hash] }

            Add-Finding -Rule 'DEEP-SWEEP' -Severity High -Category File `
                -Title 'Copy of the payload outside the usual folders' -Target $file.FullName `
                -Detail $detail -Sha256 $hash `
                -Removable -Action 'Quarantine' -ActionLabel 'move to quarantine'
        }
    }

    Stop-Check
}

function Test-RunMru {
    param(
        [string]$RunKey = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\RunMRU',
        [string]$TypedKey = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\TypedPaths'
    )

    Start-Check 'Run dialog and address bar history'

    $item = $null
    if (Test-Path -LiteralPath $RunKey) { $item = Get-Item -LiteralPath $RunKey -ErrorAction SilentlyContinue }
    if ($item) {
        foreach ($name in $item.GetValueNames()) {
            if ($name -eq 'MRUList') { continue }
            $value = [string]$item.GetValue($name)
            if (-not $value) { continue }

            if ((Expand-CmdSubstring $value) -match '(?i)powershell|pwsh|mshta|curl|wscript|cscript|cmd') {
                $risk = Get-CommandRisk $value
                if ($risk.Score -lt 3) { continue }

                Add-Finding -Rule 'RUNMRU' -Severity Medium -Category Trace `
                    -Title 'Command pasted into the Run dialog' -Target ('RunMRU :: {0}' -f $name) `
                    -Detail (Get-CommandPreview (Format-ShortPath $value) 200) -Data @{ Path = $RunKey; Name = $name }
            }
        }
    }

    # FileFix: the same trick with the File Explorer address bar. Ordinary
    # folders live here too, so only a real paste command counts.
    $item = $null
    if (Test-Path -LiteralPath $TypedKey) { $item = Get-Item -LiteralPath $TypedKey -ErrorAction SilentlyContinue }
    if ($item) {
        foreach ($name in $item.GetValueNames()) {
            $value = [string]$item.GetValue($name)
            if (-not $value) { continue }
            $verdict = Get-ClickFixVerdict -Text $value
            if (-not $verdict.Match) { continue }
            $why = (($verdict.Reasons | Select-Object -Unique) -join '; ')
            Add-Finding -Rule 'FILEFIX' -Severity Medium -Category Trace `
                -Title 'Command pasted into the File Explorer address bar' -Target ('TypedPaths :: {0}' -f $name) `
                -Detail ('{0} [{1}]' -f (Get-CommandPreview $value 160), $why) -Data @{ Path = $TypedKey; Name = $name }
        }
    }

    Stop-Check
}

function Test-PowerShellHistory {
    param([string]$Path = '')

    Start-Check 'PowerShell history'

    if (-not $Path) {
        if (-not $env:APPDATA) { Stop-Check; return }
        $Path = Join-Path $env:APPDATA 'Microsoft\Windows\PowerShell\PSReadLine\ConsoleHost_history.txt'
    }

    if (-not (Test-Path -LiteralPath $Path)) { Stop-Check; return }
    if (Test-QuietPath $Path) { Stop-Check; return }

    $lines = @()
    try {
        $lines = @(Get-Content -LiteralPath $Path -ErrorAction Stop)
    } catch {
        $lines = @()
    }

    $start = [Math]::Max(0, $lines.Count - 5000)
    $reported = 0
    $reportedLines = @{}
    for ($index = $start; $index -lt $lines.Count; $index++) {
        if ($reported -ge 8) { break }
        $line = [string]$lines[$index]
        if (-not $line -or $line.Length -lt 12) { continue }

        $verdict = Get-ClickFixVerdict -Text $line
        if (-not $verdict.Match) { continue }

        $why = (($verdict.Reasons | Select-Object -Unique) -join '; ')
        Add-Finding -Rule 'PSHISTORY' -Severity Low -Category Trace `
            -Title 'ClickFix-style command in PowerShell history' `
            -Target ('{0} (line {1})' -f $Path, ($index + 1)) `
            -Detail ('{0} [{1}]' -f (Get-CommandPreview $line 120), $why) `
            -Data @{ Path = $Path; Entries = @(@{ Index = $index; Text = $line }) }
        $reportedLines[$index] = $true
        $reported++
    }

    # A pasted TerminalFix command can span several lines, and PSReadLine
    # stores multi-line entries across consecutive lines. Look at short
    # windows for the strong TerminalFix markers, but do not double-report a
    # line that already produced a single-line finding.
    $strong = '(?is)(conhost(\.exe)?\b.*--headless|--headless.*\b(powershell|pwsh)\b|i am not a robot\s*-\s*cloudflare id|starting cloudflare verification|get_verify\?i=|debug_info\?i=|&runned=|cloudredirect\.online|forest-pet\.com|qurl\.sh)'
    $lineMarker = '(?i)(conhost|--headless|cloudflare|get_verify|debug_info|&runned|cloudredirect|forest-pet|qurl\.sh|attrib|currentversion\\run)'
    $window = 12
    $index = $start
    while ($index -lt $lines.Count -and $reported -lt 8) {
        $end = [Math]::Min($lines.Count - 1, $index + $window - 1)
        $nearReported = $false
        $nearStart = [Math]::Max($start, $index - $window)
        for ($check = $nearStart; $check -le $end; $check++) {
            if ($reportedLines.ContainsKey($check)) { $nearReported = $true; break }
        }
        if ($nearReported) { $index++; continue }

        $block = @($lines[$index..$end] | ForEach-Object { [string]$_ })
        $joined = ($block -join "`n")
        if ($joined.Length -lt 12 -or $joined -notmatch $strong) { $index++; continue }

        $first = 0
        for ($lineIndex = 0; $lineIndex -lt $block.Count; $lineIndex++) {
            if ($block[$lineIndex] -match $lineMarker) {
                $first = $lineIndex
                break
            }
        }
        $paste = @($block[$first..($block.Count - 1)]) -join "`n"
        $verdict = Get-ClickFixVerdict -Text $paste
        if (-not $verdict.Match) { $index++; continue }

        # The window can also hold the user's own commands. Only lines with a
        # campaign marker and the lines they continue on belong to the paste.
        $entries = @()
        $continued = $false
        for ($lineIndex = $first; $lineIndex -lt $block.Count; $lineIndex++) {
            if ($continued -or $block[$lineIndex] -match $lineMarker) {
                $entries += @{ Index = $index + $lineIndex; Text = $block[$lineIndex] }
                $continued = $block[$lineIndex].TrimEnd().EndsWith('`')
            }
        }

        $why = (($verdict.Reasons | Select-Object -Unique) -join '; ')
        Add-Finding -Rule 'PSHISTORY' -Severity Low -Category Trace `
            -Title 'ClickFix-style command in PowerShell history' `
            -Target ('{0} (line {1})' -f $Path, ($index + $first + 1)) `
            -Detail ('multi-line paste: {0} [{1}]' -f (Get-CommandPreview $paste 120), $why) `
            -Data @{ Path = $Path; Entries = $entries }
        $reported++
        $index = $end + 1
    }

    Stop-Check
}

function Test-PowerShellScriptBlocks {
    param(
        [object[]]$Events = $null,
        [int]$Days = 30,
        [int]$MaxEvents = 1500
    )

    Start-Check 'PowerShell script-block log'

    if ($null -eq $Events) {
        $Events = @()
        try {
            $Events = @(Get-WinEvent -FilterHashtable @{
                LogName   = 'Microsoft-Windows-PowerShell/Operational'
                Id        = 4104
                StartTime = (Get-Date).AddDays(-$Days)
            } -MaxEvents $MaxEvents -ErrorAction Stop)
        } catch {
            $Events = @()
        }
    }

    $reported = 0
    foreach ($evt in @($Events)) {
        if ($reported -ge 8) { break }
        if (-not $evt) { continue }

        $text = ''
        $path = ''
        $when = ''
        $number = ''
        $total = ''

        try {
            if ($evt.PSObject.Properties['ScriptBlockText'] -or $evt.PSObject.Properties['Path']) {
                if ($evt.PSObject.Properties['ScriptBlockText']) { $text = [string]$evt.ScriptBlockText }
                if ($evt.PSObject.Properties['Path']) { $path = [string]$evt.Path }
                if ($evt.PSObject.Properties['TimeCreated']) { $when = [string]$evt.TimeCreated }
                if ($evt.PSObject.Properties['MessageNumber']) { $number = [string]$evt.MessageNumber }
                if ($evt.PSObject.Properties['MessageTotal']) { $total = [string]$evt.MessageTotal }
            } else {
                $xml = [xml]$evt.ToXml()
                foreach ($node in @($xml.Event.EventData.Data)) {
                    $name = [string]$node.Name
                    $value = [string]$node.'#text'
                    switch ($name) {
                        'ScriptBlockText' { $text = $value }
                        'Path'            { $path = $value }
                        'MessageNumber'   { $number = $value }
                        'MessageTotal'    { $total = $value }
                    }
                }
                if ($evt.PSObject.Properties['TimeCreated']) {
                    try { $when = $evt.TimeCreated.ToString('yyyy-MM-dd HH:mm:ss') } catch { $when = [string]$evt.TimeCreated }
                }
            }
        } catch {
            continue
        }

        if (-not $text) { continue }
        if ($path) { continue }
        if ($total -and $total -ne '1') { continue }
        if ($number -and $number -ne '1') { continue }
        if ($text.Contains('MrBeastScamRemover-Engine-Marker')) { continue }
        if ($text.Length -lt 12) { continue }

        $verdict = Get-ClickFixVerdict -Text $text
        if (-not $verdict.Match) { continue }

        $why = (($verdict.Reasons | Select-Object -Unique) -join '; ')
        $target = 'PowerShell script-block log'
        if ($when) { $target = 'PowerShell script-block log :: ' + $when }

        Add-Finding -Rule 'PSSCRIPTBLOCK' -Severity Low -Category Trace `
            -Title 'ClickFix-style command in PowerShell script-block log' `
            -Target $target `
            -Detail ('{0} [{1}] - evidence only; the log is left in place' -f (Get-CommandPreview $text 120), $why)
        $reported++
    }

    Stop-Check
}

function Test-ClipboardDocument {
    param([string]$Text, [string[]]$Reasons)

    # A copied article, ticket or indicator list names these campaigns without
    # carrying a command. A lure is short, or it has a command of its own.
    $lines = @($Text -split '\r?\n' | Where-Object { $_.Trim() })
    if ($lines.Count -lt 12) { return $false }
    return (@($Reasons | Where-Object { $_ -notlike 'references *' }).Count -eq 0)
}

function Test-ClipboardLure {
    param([string]$Text)

    Start-Check 'Clipboard lure'

    if (-not $PSBoundParameters.ContainsKey('Text')) {
        $Text = ''
        try { $Text = [string](Get-Clipboard -Raw -ErrorAction Stop) } catch { $Text = '' }
    }

    if ($Text) {
        $verdict = Get-ClickFixVerdict -Text $Text
        if ($verdict.Match -and -not (Test-ClipboardDocument -Text $Text -Reasons $verdict.Reasons)) {
            $why = (($verdict.Reasons | Select-Object -Unique) -join '; ')
            Add-Finding -Rule 'CLIPBOARD-LURE' -Severity Medium -Category Clipboard `
                -Title 'ClickFix-style command is sitting on the clipboard' -Target 'Windows clipboard' `
                -Detail ('Do not paste it into Run or PowerShell. {0} [{1}]' -f (Get-CommandPreview $Text 140), $why) `
                -Removable -Action 'ClearClipboard' -ActionLabel 'save a copy in quarantine and clear the clipboard' `
                -Data @{ Text = $Text }
        }
    }

    Stop-Check
}

#endregion

#region remedies

# What the tool does about each rule. One place, so a rule can never be
# detected without a decision about how to resolve it.
#   Fix    confirmed infection, resolved after one yes
#   Review could be yours, asked one by one, default no
#   Trace  a leftover that does nothing by itself, cleaned after one yes
#   Auto   Fix when the finding is High, otherwise Review
# Rules that are not here are evidence or status (Prefetch, BAM, event log,
# credential store writes, client mods) and stay in place on purpose.
$script:RemedyRules = @{
    'SCRIPT-PROFILE'         = @('Quarantine', 'Review')
    'TEMP-UNSIGNED-EXE'      = @('Quarantine', 'Review')
    'FAMILY-REVIEW'          = @('Quarantine', 'Review')
    'STARTUP-UNSIGNED'       = @('Quarantine', 'Review')
    'STARTUP-SCRIPT-REVIEW'  = @('Quarantine', 'Review')
    'STARTUP-BATCH'          = @('Quarantine', 'Fix')
    'STARTUP-BATCH-REVIEW'   = @('Quarantine', 'Review')
    'STARTUP-EXE'            = @('Quarantine', 'Review')
    'EDGE-DLL'               = @('Quarantine', 'Fix')
    'EDGE-DLL-REVIEW'        = @('Quarantine', 'Review')
    'JLI-REVIEW'             = @('Quarantine', 'Review')
    'JLI-CONTEXT'            = @('Quarantine', 'Review')
    'DISCORD-DLL'            = @('Quarantine', 'Fix')
    'DISCORD-EXTRA'          = @('Quarantine', 'Auto')
    'DISCORD-INJECTED'       = @('RepairDiscord', 'Fix')
    'DISCORD-MODIFIED'       = @('RepairDiscord', 'Review')
    'EDITOR-EXTENSION'       = @('Quarantine', 'Fix')
    'AIAGENT-STAGING'        = @('Quarantine', 'Auto')
    'AIAGENT-EXTENSION'      = @('Quarantine', 'Fix')
    'AIAGENT-CONFIG'         = @('Quarantine', 'Auto')
    'TERMINALFIX-STAGING'    = @('Quarantine', 'Fix')
    'TERMINALFIX-PYTHON'     = @('Quarantine', 'Fix')
    'SIDELOAD-STAGING'       = @('Quarantine', 'Fix')
    'SIDELOAD-REVIEW'        = @('Quarantine', 'Review')
    'KONGTUKE-STAGING'       = @('Quarantine', 'Fix')
    'KONGTUKE-THEMES-REVIEW' = @('Quarantine', 'Review')
    'KONGTUKE-PROFILE'       = @('Quarantine', 'Auto')
    'KONGTUKE-PYTHON'        = @('Quarantine', 'Auto')
    'KONGTUKE-FINGER'        = @('Quarantine', 'Fix')
    'KONGTUKE-EXTENSION'     = @('Quarantine', 'Fix')
    'KONGTUKE-STARTUP'       = @('Quarantine', 'Fix')
    'KONGTUKE-INJECTED'      = @('RepairScript', 'Fix')
    'FAKECHEAT-FILE'         = @('Quarantine', 'Auto')
    'BROWSER-EXT-FAMILY'     = @('Quarantine', 'Fix')
    'BROWSER-EXT-UNPACKED'   = @('Quarantine', 'Review')
    'BROWSER-FORCED-EXT'     = @('RemoveForcedExtension', 'Auto')
    'BROWSER-LAUNCH-FLAG'    = @('RepairShortcut', 'Auto')
    'SOURCE-VCXPROJ'         = @('RepairProject', 'Fix')
    'SOURCE-IMGUI'           = @('Quarantine', 'Review')
    'SOURCE-SDK'             = @('Quarantine', 'Review')
    'RUN-VALUE-REVIEW'       = @('RemoveValue', 'Review')
    'TERMINALFIX-RUN'        = @('RemoveValue', 'Fix')
    'SIDELOAD-RUN'           = @('RemoveValue', 'Fix')
    'KONGTUKE-RUN'           = @('RemoveValue', 'Fix')
    'FAKECHEAT-RUN'          = @('RemoveValue', 'Fix')
    'FAKECHEAT-SERVER'       = @('RemoveValue', 'Fix')
    'FAKECHEAT-MODULES'      = @('RemoveKey', 'Fix')
    'LOGON-HOOK'             = @('RemoveValue', 'Auto')
    'POLICY-SCRIPT'          = @('RemovePolicyScript', 'Auto')
    'TASK-REVIEW'            = @('UnregisterTask', 'Review')
    'AIAGENT-TASK'           = @('UnregisterTask', 'Fix')
    'TERMINALFIX-TASK'       = @('UnregisterTask', 'Fix')
    'SIDELOAD-TASK'          = @('UnregisterTask', 'Fix')
    'KONGTUKE-TASK'          = @('UnregisterTask', 'Auto')
    'FAKECHEAT-TASK'         = @('UnregisterTask', 'Fix')
    'SERVICE-USERPATH'       = @('DisableService', 'Review')
    'COM-UNSIGNED'           = @('RemoveKey', 'Review')
    'APPINIT'                = @('SetValue', 'Review')
    'WINLOGON-SHELL'         = @('SetValue', 'Fix')
    'WINLOGON-USERINIT'      = @('SetValue', 'Fix')
    'STARTUP-REDIRECT'       = @('SetValue', 'Review')
    'IFEO-DEBUGGER'          = @('RemoveValue', 'Review')
    'SILENT-EXIT'            = @('RemoveValue', 'Fix')
    'HOSTS-ENTRY'            = @('RemoveHostsLine', 'Fix')
    'HOSTS-C2'               = @('RemoveHostsLine', 'Fix')
    'MALICIOUS-PROCESS'      = @('StopProcess', 'Fix')
    'JLI-PROCESS'            = @('StopProcess', 'Fix')
    'AIAGENT-PROCESS'        = @('StopProcess', 'Fix')
    'TERMINALFIX-PROCESS'    = @('StopProcess', 'Fix')
    'KONGTUKE-PROCESS'       = @('StopProcess', 'Fix')
    'FAKECHEAT-PROCESS'      = @('StopProcess', 'Fix')
    'C2-CONNECTION'          = @('StopProcess', 'Fix')
    'RUNMRU'                 = @('RemoveValue', 'Trace')
    'FILEFIX'                = @('RemoveValue', 'Trace')
    'PSHISTORY'              = @('RemoveHistoryLine', 'Trace')
    'C2-DNS'                 = @('FlushDns', 'Trace')
    'EXT-DNS'                = @('FlushDns', 'Trace')
    'KONGTUKE-DNS'           = @('FlushDns', 'Trace')
    'FAKECHEAT-DNS'          = @('FlushDns', 'Trace')
    'DEFENDER-EXCLUSION'     = @('RemoveExclusion', 'Auto')
    'DEFENDER-CLOUD-OFF'     = @('RestoreDefenderCloud', 'Review')
    'SMARTSCREEN-OFF'        = @('SetValue', 'Review')
    'SMARTSCREEN-POLICY'     = @('RemoveValue', 'Review')
    'TOOL-LOCKED'            = @('RemoveValue', 'Review')
    'DEFENDER-OFF'           = @('EnableDefender', 'Review')
    'DEFENDER-RTP-OFF'       = @('EnableDefender', 'Review')
}

$script:RemedyLabels = @{
    'Quarantine'            = 'move to quarantine'
    'RepairDiscord'         = 'put the original Discord loader back'
    'RepairScript'          = 'cut the worm block out and keep your script'
    'RepairProject'         = 'empty the malicious build command and keep the project'
    'RepairShortcut'        = 'remove the flag and keep the shortcut'
    'RemoveForcedExtension' = 'remove the policy that forces the extension'
    'RemoveValue'           = 'back up and remove the registry value'
    'RemoveKey'             = 'export and remove the registry key'
    'RemovePolicyScript'    = 'remove the entry from the local policy file'
    'UnregisterTask'        = 'export to XML and unregister'
    'DisableService'        = 'stop and disable the service'
    'SetValue'              = 'back up and restore the Windows default'
    'RemoveHostsLine'       = 'remove the line from the hosts file'
    'StopProcess'           = 'stop the process'
    'RemoveHistoryLine'     = 'remove the pasted command from the history file'
    'FlushDns'              = 'clear the DNS cache'
    'EnableDefender'        = 'turn Windows Defender back on'
    'RemoveExclusion'       = 'remove the exclusion so Defender scans it again'
    'RestoreDefenderCloud'  = 'turn cloud protection and safe sample submission back on'
}

# Persistence and processes go first, so nothing is started again or holds a
# file open while the files are moved.
$script:RemedyOrder = @(
    'StopProcess', 'DisableService', 'UnregisterTask', 'RemoveWmiConsumer', 'RemoveForcedExtension',
    'RemoveValue', 'RemoveKey', 'SetValue', 'RemovePolicyScript', 'Quarantine', 'RepairDiscord',
    'RepairScript', 'RepairProject', 'RepairShortcut', 'RemoveHostsLine', 'RemoveHistoryLine',
    'FlushDns', 'ClearClipboard', 'EnableDefender',
    'RemoveExclusion', 'RestoreDefenderCloud'
)

$script:DoneResults = @('quarantined', 'removed', 'unregistered', 'cleared', 'repaired', 'stopped', 'disabled', 'enabled', 'covered')

$script:CriticalProcesses = @(
    'system', 'idle', 'registry', 'smss', 'csrss', 'wininit', 'winlogon', 'services', 'lsass', 'lsaiso',
    'svchost', 'fontdrvhost', 'dwm', 'explorer', 'sihost', 'conhost', 'memory compression'
)

function Get-ProtectedFolders {
    # Folders that must never be moved as a whole, whatever a rule says.
    $folders = @(
        $env:SystemRoot, $env:ProgramFiles, ${env:ProgramFiles(x86)}, $env:ProgramData, $env:PUBLIC,
        $env:USERPROFILE, $env:APPDATA, $env:LOCALAPPDATA, $env:TEMP, $script:QuarantineRoot
    )
    foreach ($name in @('Desktop', 'MyDocuments', 'MyPictures', 'MyMusic', 'MyVideos', 'Startup', 'CommonStartup',
            'StartMenu', 'CommonStartMenu', 'Programs', 'CommonPrograms', 'Favorites', 'SendTo', 'Fonts')) {
        $folders += [Environment]::GetFolderPath($name)
    }
    if ($env:USERPROFILE) {
        foreach ($name in @('Downloads', 'Desktop', 'Documents', 'Pictures', 'Videos', 'Music', 'OneDrive', 'AppData\LocalLow', 'source')) {
            $folders += (Join-Path $env:USERPROFILE $name)
        }
    }
    if ($env:PUBLIC) { foreach ($name in @('Desktop', 'Documents', 'Downloads')) { $folders += (Join-Path $env:PUBLIC $name) } }
    if ($env:APPDATA) { $folders += (Join-Path $env:APPDATA 'Microsoft\Windows\Themes') }
    if ($env:LOCALAPPDATA) {
        $folders += (Join-Path $env:LOCALAPPDATA 'Programs')
        $folders += (Join-Path $env:LOCALAPPDATA 'Packages')
    }
    return @($folders | Where-Object { $_ } | ForEach-Object { $_.TrimEnd('\') } | Select-Object -Unique)
}

function Test-IsLink {
    param($Item)

    # OneDrive marks its files as reparse points too. Those hold real data, so
    # only junctions and symbolic links count as links.
    if (($Item.Attributes -band [IO.FileAttributes]::ReparsePoint) -eq 0) { return $false }
    return (@('Junction', 'SymbolicLink') -contains [string]$Item.LinkType)
}

function Test-SafeToMove {
    param([string]$Path)

    # Last guard before anything leaves its place. A wrong finding must not
    # be able to take Windows, a whole profile folder or a drive with it.
    if (-not $Path) { return $false }
    $full = ''
    try { $full = [IO.Path]::GetFullPath($Path).TrimEnd('\') } catch { return $false }
    if ($full -notmatch '^[A-Za-z]:\\.+') { return $false }
    if (Test-QuietPath $full) { return $false }

    $item = $null
    try { $item = Get-Item -LiteralPath $full -Force -ErrorAction Stop } catch { return $false }
    if (Test-IsLink $item) { return $false }

    $windows = $env:SystemRoot.TrimEnd('\') + '\'
    if (($full + '\').StartsWith($windows, [StringComparison]::OrdinalIgnoreCase)) {
        if (-not $full.StartsWith($windows + 'Temp\', [StringComparison]::OrdinalIgnoreCase)) { return $false }
    }
    if (-not $item.PSIsContainer) { return $true }

    foreach ($protected in Get-ProtectedFolders) {
        if (($protected + '\').StartsWith($full + '\', [StringComparison]::OrdinalIgnoreCase)) { return $false }
    }
    foreach ($root in @($env:ProgramFiles, ${env:ProgramFiles(x86)})) {
        if ($root -and $full.StartsWith($root.TrimEnd('\') + '\', [StringComparison]::OrdinalIgnoreCase)) { return $false }
    }
    return $true
}

function Get-FindingRemedy {
    param([string]$Rule, [string]$Severity, [string]$Target, [string]$Detail, [hashtable]$Data = @{})

    if (-not $script:RemedyRules.ContainsKey($Rule)) { return $null }
    $action, $tier = $script:RemedyRules[$Rule]
    $info = @{}
    if ($Data) { foreach ($key in $Data.Keys) { $info[$key] = $Data[$key] } }

    if ($tier -eq 'Auto') {
        $tier = 'Review'
        if ($Severity -eq 'High') { $tier = 'Fix' }
    }
    if ($info.ContainsKey('Tier')) { $tier = $info.Tier }

    # A process and a shortcut share one rule.
    if ($Rule -eq 'BROWSER-LAUNCH-FLAG' -and $Target -match '\(PID \d+\)$') { $action = 'StopProcess' }
    if ($Rule -eq 'AIAGENT-CONFIG' -and $Target -eq 'OPENCODE_CONFIG environment variable') {
        $action = 'RemoveValue'
        $info.Path = 'HKCU:\Environment'; $info.Name = 'OPENCODE_CONFIG'
    }

    $winNt = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
    switch ($Rule) {
        'WINLOGON-SHELL'    { $info.Path = ($Target -split ' :: ', 2)[0]; $info.Name = 'Shell'; $info.Value = 'explorer.exe'; $info.Type = 'String' }
        'WINLOGON-USERINIT' { $info.Path = ($Target -split ' :: ', 2)[0]; $info.Name = 'Userinit'; $info.Value = (Join-Path $env:SystemRoot 'System32\userinit.exe') + ','; $info.Type = 'String' }
        'APPINIT'           { $info.Path = $Target; $info.Name = 'AppInit_DLLs'; $info.Value = ''; $info.Type = 'String' }
        'STARTUP-REDIRECT'  { $info.Path = $Target; $info.Name = 'Startup'; $info.Value = '%USERPROFILE%\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup'; $info.Type = 'ExpandString' }
        'IFEO-DEBUGGER'     { $info.Path = "$winNt\Image File Execution Options\$Target"; $info.Name = 'Debugger' }
        'SILENT-EXIT'       { $info.Path = "$winNt\SilentProcessExit\" + ($Target -split ' :: ', 2)[-1]; $info.Name = 'MonitorProcess' }
        'LOGON-HOOK'        { if ($Target -match '^(.+) :: (.+)$') { $info.Path = $Matches[1]; $info.Name = $Matches[2] } }
    }

    switch ($action) {
        'Quarantine' {
            if (-not $info.ContainsKey('Paths')) { $info.Paths = @($Target) }
            $info.Paths = @($info.Paths | Where-Object { Test-SafeToMove $_ })
            if ($info.Paths.Count -eq 0) { return $null }
        }
        'UnregisterTask' {
            if (-not $info.Name -and $Target -match '^(.*\\)([^\\]+)$') { $info.Path = $Matches[1]; $info.Name = $Matches[2] }
            if (-not $info.Name) { return $null }
        }
        'StopProcess' {
            if ($Target -match '^(.+) \(PID (\d+)\)$') { $info.ProcessName = $Matches[1]; $info.ProcessId = [int]$Matches[2] }
            if (-not $info.ProcessId) { return $null }
            $name = ([string]$info.ProcessName) -replace '(?i)\.exe$', ''
            $name = $name.Trim()
            if ($script:CriticalProcesses -contains $name.ToLowerInvariant() -or $info.ProcessId -eq $PID) { return $null }
            # Process IDs are reused, so remember which process this was.
            try { $info.Started = (Get-Process -Id $info.ProcessId -ErrorAction Stop).StartTime.Ticks } catch { }
        }
        'RemoveHostsLine' {
            $info.Path = ($Target -split ' :: ', 2)[0]
            $info.Line = $Detail
        }
        'RemovePolicyScript' {
            if ($Target -notmatch '^(.+) :: (\w+) (\d+)$') { return $null }
            $info.Path = $Matches[1]; $info.Section = $Matches[2]; $info.Index = [int]$Matches[3]
        }
        'DisableService' { $info.Name = $Target }
        'RemoveKey'      { if (-not $info.Path) { return $null } }
        'RemoveValue'    { if (-not $info.Path -or -not $info.Name) { return $null } }
        'RemoveHistoryLine' { if (-not $info.Entries) { return $null } }
        'RemoveExclusion' { if (-not $info.Kind -or -not $info.Value) { return $null } }
        'RemoveForcedExtension' { if (-not $info.Key) { return $null } }
        'EnableDefender' { if (Test-OtherAntivirus) { return $null } }
    }

    $label = $script:RemedyLabels[$action]
    if ($action -eq 'Quarantine' -and $info.Paths.Count -gt 1) { $label = 'move {0} files to quarantine' -f $info.Paths.Count }
    elseif ($action -eq 'Quarantine' -and (Test-Path -LiteralPath $info.Paths[0] -PathType Container)) { $label = 'move the folder to quarantine' }
    if ($Rule -eq 'SOURCE-SDK' -or $Rule -eq 'SOURCE-IMGUI') { $label = 'move the infected file to quarantine; you then restore a clean copy' }

    return [pscustomobject]@{ Action = $action; Tier = $tier; Label = $label; Data = $info }
}

function Test-OtherAntivirus {
    # Defender switches itself off when another antivirus takes over.
    try {
        $products = @(Get-CimInstance -Namespace 'root/SecurityCenter2' -ClassName AntiVirusProduct -ErrorAction Stop)
        return (@($products | Where-Object { $_.displayName -and $_.displayName -notmatch '(?i)defender' }).Count -gt 0)
    } catch { return $false }
}

function Get-FindingTier {
    param($Finding)

    if (-not $Finding.Removable) { return '' }
    if ($Finding.PSObject.Properties['Tier'] -and $Finding.Tier) { return [string]$Finding.Tier }
    return 'Fix'
}

function Get-FindingKey {
    param([string]$Rule, [string]$Target)
    return ($Rule + '|' + $Target).ToLowerInvariant()
}

function Read-TextExact {
    param([string]$Path)

    # Latin-1 maps every byte to one character, so a file without a byte
    # order mark goes back to disk byte for byte outside the edited part.
    $bytes = [IO.File]::ReadAllBytes($Path)
    $encoding = [Text.Encoding]::GetEncoding(28591)
    $skip = 0
    if ($bytes.Length -ge 2 -and $bytes[0] -eq 0xFF -and $bytes[1] -eq 0xFE) { $encoding = New-Object Text.UnicodeEncoding($false, $true); $skip = 2 }
    elseif ($bytes.Length -ge 2 -and $bytes[0] -eq 0xFE -and $bytes[1] -eq 0xFF) { $encoding = New-Object Text.UnicodeEncoding($true, $true); $skip = 2 }
    $mark = @()
    if ($skip) { $mark = $bytes[0..($skip - 1)] }
    return [pscustomobject]@{ Text = $encoding.GetString($bytes, $skip, $bytes.Length - $skip); Encoding = $encoding; Mark = [byte[]]$mark }
}

function Write-TextExact {
    param([string]$Path, $Source, [string]$Text)

    $body = $Source.Encoding.GetBytes($Text)
    $all = New-Object byte[] ($Source.Mark.Length + $body.Length)
    [Array]::Copy($Source.Mark, 0, $all, 0, $Source.Mark.Length)
    [Array]::Copy($body, 0, $all, $Source.Mark.Length, $body.Length)

    $attributes = [IO.File]::GetAttributes($Path)
    $blocking = [IO.FileAttributes]::ReadOnly -bor [IO.FileAttributes]::Hidden -bor [IO.FileAttributes]::System
    if (($attributes -band $blocking) -ne 0) { [IO.File]::SetAttributes($Path, [IO.FileAttributes]::Normal) }
    try { [IO.File]::WriteAllBytes($Path, $all) }
    finally { if (($attributes -band $blocking) -ne 0) { [IO.File]::SetAttributes($Path, $attributes) } }
}

function Backup-FileCopy {
    param([string]$Path)

    Ensure-Quarantine
    $backup = Get-QuarantinePath ((Split-Path -Path $Path -Leaf) + '.original.quarantine')
    [IO.File]::Copy($Path, $backup, $false)
    [IO.File]::SetAttributes($backup, [IO.FileAttributes]::Normal)
    return $backup
}

function Edit-FileText {
    param([string]$Path, [scriptblock]$Edit)

    # Copies the file to quarantine, then writes the edited text. The script
    # block gets the text and returns the new one.
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) { throw 'file no longer exists' }
    $source = Read-TextExact -Path $Path
    $text = [string](& $Edit $source.Text)
    if ($text -ceq $source.Text) { throw 'nothing to repair; the file changed since the scan' }

    $backup = Backup-FileCopy -Path $Path
    Write-TextExact -Path $Path -Source $source -Text $text
    return $backup
}

function Restore-RepairedFile {
    param([string]$Backup, [string]$Original)

    $attributes = $null
    if (Test-Path -LiteralPath $Original) {
        $attributes = [IO.File]::GetAttributes($Original)
        [IO.File]::SetAttributes($Original, [IO.FileAttributes]::Normal)
    }
    [IO.File]::Copy($Backup, $Original, $true)
    if ($null -ne $attributes) { [IO.File]::SetAttributes($Original, $attributes) }
    Remove-Item -LiteralPath $Backup -Force -ErrorAction Stop
}

function Remove-HostsLine {
    param([string]$Text, [string]$Line)
    $kept = foreach ($match in [regex]::Matches($Text, '[^\r\n]*(?:\r\n|\n|\r|\z)')) {
        if ($match.Value.Trim() -cne $Line) { $match.Value }
    }
    return ($kept -join '')
}

function Remove-WormBlock {
    param([string]$Text)

    $marker = [regex]::Escape($script:KongTukeScriptMarker)
    $prefix = '[ \t]*(?:#|rem\b|::|//|'')[ \t]*'
    return [regex]::Replace($Text, ('(?ims)^' + $prefix + $marker + '[ \t]*\r?\n.*?^' + $prefix + $marker + '-end[ \t]*(?:\r?\n|\z)'), '')
}

function Remove-HistoryEntries {
    param([string]$Text, [object[]]$Entries)

    # The history file is UTF-8 but was read one byte per character, so only
    # the plain ASCII part of a line is compared.
    $lines = @([regex]::Matches($Text, '[^\r\n]*(?:\r\n|\n|\r|\z)') | ForEach-Object { $_.Value })
    $plain = @($lines | ForEach-Object { $_ -replace '[^\x20-\x7E]', '' })
    $drop = @{}
    foreach ($entry in $Entries) {
        $wanted = ([string]$entry.Text) -replace '[^\x20-\x7E]', ''
        $index = [int]$entry.Index
        if ($index -ge $plain.Count -or $plain[$index] -cne $wanted) { $index = [Array]::IndexOf([string[]]$plain, $wanted) }
        if ($index -ge 0) { $drop[$index] = $true }
    }
    $keep = for ($index = 0; $index -lt $lines.Count; $index++) { if (-not $drop.ContainsKey($index)) { $lines[$index] } }
    return ($keep -join '')
}

function Test-BadBuildCommand {
    param([string]$Text)

    $markers = @($script:FamilyMarkers[0], $script:FamilyMarkers[1], $script:KnownC2Domains[0]) | ForEach-Object { [regex]::Escape($_) }
    if ($Text -match ('(?i)(' + ($markers -join '|') + '|VccLibaries|Luckyware|PFNMX_|PFNX_)')) { return $true }
    return ($Text -match '(?i)powershell[^<]{0,120}(-enc(odedcommand)?\b|-w(indowstyle)?\s+h\b|DownloadString|DownloadFile|FromBase64String|Invoke-Expression|\biex\b)')
}

function Remove-BadBuildCommand {
    param([string]$Text)

    return [regex]::Replace($Text, '(?is)(<PreBuildEvent[^>]*>)(.*?)(</PreBuildEvent>)', {
        param($match)
        if (-not (Test-BadBuildCommand $match.Groups[2].Value)) { return $match.Value }
        $body = [regex]::Replace($match.Groups[2].Value, '(?is)<Command>.*?</Command>', '<Command></Command>')
        if (Test-BadBuildCommand $body) { $body = '' }
        return $match.Groups[1].Value + $body + $match.Groups[3].Value
    })
}

function Remove-BrowserLaunchFlags {
    param([string]$Arguments)

    $value = '(?:"[^"]*"|''[^'']*''|[^\s"]+)'
    $clean = [regex]::Replace($Arguments, '(?i)"--(?:load-extension|disable-extensions-except)=[^"]*"', '')
    $clean = [regex]::Replace($clean, ('(?i)--(?:load-extension|disable-extensions-except)(?:=|\s+)' + $value), '')
    $clean = [regex]::Replace($clean, '(?i)--remote-debugging-(?:port(?:=\d+|\s+\d+)?|pipe)', '')
    return ([regex]::Replace($clean, '\s{2,}', ' ')).Trim()
}

function Remove-PolicyScriptEntry {
    param([string]$Text, [string]$Section, [int]$Index)

    # Windows reads the entries from 0 upwards and stops at the first gap, so
    # the ones after the removed entry move down by one.
    $current = ''
    $lines = foreach ($line in ($Text -split '\r?\n')) {
        if ($line -match '^\s*\[(\w+)\]') { $current = $Matches[1]; $line; continue }
        if ($current -ieq $Section -and $line -match '^(\s*)(\d+)(CmdLine|Parameters)(\s*=.*)$') {
            $number = [int]$Matches[2]
            if ($number -eq $Index) { continue }
            if ($number -gt $Index) { '{0}{1}{2}{3}' -f $Matches[1], ($number - 1), $Matches[3], $Matches[4]; continue }
        }
        $line
    }
    return ($lines -join "`r`n")
}

function Update-PolicyVersion {
    param([string]$ScriptsIni)

    # Without a new version number Windows keeps running the cached list.
    $scope = Split-Path -Parent (Split-Path -Parent $ScriptsIni)
    $gpt = Join-Path (Split-Path -Parent $scope) 'gpt.ini'
    if (-not (Test-Path -LiteralPath $gpt)) { return '' }
    $step = 1
    if ((Split-Path -Leaf $scope) -ieq 'User') { $step = 65536 }
    return Edit-FileText -Path $gpt -Edit {
        param($text)
        [regex]::Replace($text, '(?im)^(Version\s*=\s*)(\d+)', { param($m) $m.Groups[1].Value + ([long]$m.Groups[2].Value + $step) })
    }
}

function Get-ProviderPath {
    param([string]$Path)
    return ($Path -replace '^Microsoft\.PowerShell\.Core\\Registry::', 'Registry::')
}

function Save-RegistryValue {
    param([string]$Path, [string]$Name)

    # One value, one backup. Importing a whole exported Run key would also put
    # back every other value the user changed since.
    Ensure-Quarantine
    $item = Get-Item -LiteralPath $Path -ErrorAction Stop
    $record = [ordered]@{ Path = (Get-ProviderPath $Path); Name = $Name; Existed = ($item.GetValueNames() -contains $Name); Type = ''; Value = @() }
    if ($record.Existed) {
        $record.Type = [string]$item.GetValueKind($Name)
        $value = $item.GetValue($Name, $null, [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
        if ($value -is [byte[]]) { $record.Value = @([Convert]::ToBase64String($value)) } else { $record.Value = @($value | ForEach-Object { [string]$_ }) }
    }
    $safe = $Name -replace '[^A-Za-z0-9._-]', '_'
    if (-not $safe) { $safe = 'default' }
    $file = Get-QuarantinePath ('value_{0}.json' -f $safe)
    [IO.File]::WriteAllText($file, (ConvertTo-Json -InputObject $record -Depth 4), (New-Object Text.UTF8Encoding($false)))
    return $file
}

function Set-RegistryValueTyped {
    param([string]$Path, [string]$Name, [string]$Type, [string[]]$Value)

    if (-not (Test-Path -LiteralPath $Path)) { New-Item -Path $Path -Force -ErrorAction Stop | Out-Null }
    $first = ''
    if ($Value -and $Value.Count -gt 0) { $first = $Value[0] }
    $data = switch ($Type) {
        'DWord'       { [int]$first }
        'QWord'       { [long]$first }
        'Binary'      { , [Convert]::FromBase64String($first) }
        'MultiString' { , [string[]]$Value }
        default       { $first }
    }
    $target = $Name
    if (-not $target) { $target = '(default)' }
    New-ItemProperty -LiteralPath $Path -Name $target -Value $data -PropertyType $Type -Force -ErrorAction Stop | Out-Null
}

function Restore-RegistryValue {
    param([string]$BackupPath)

    $record = Get-Content -LiteralPath $BackupPath -Raw -Encoding UTF8 | ConvertFrom-Json
    if ($record.Path -notmatch '^(HK(LM|CU):\\|Registry::HKEY_)') { throw 'unexpected registry path in the backup' }
    if ($record.Existed) {
        Set-RegistryValueTyped -Path $record.Path -Name $record.Name -Type $record.Type -Value @($record.Value)
    } else {
        Remove-ItemProperty -LiteralPath $record.Path -Name $record.Name -Force -ErrorAction Stop
    }
}

function Get-FolderFiles {
    param([string]$Folder)

    # Own walk, because links are not followed: they can point anywhere.
    $files = New-Object System.Collections.Generic.List[object]
    $links = New-Object System.Collections.Generic.List[object]
    $queue = New-Object System.Collections.Generic.Queue[string]
    $queue.Enqueue($Folder)
    while ($queue.Count -gt 0) {
        foreach ($item in @(Get-ChildItem -LiteralPath $queue.Dequeue() -Force -ErrorAction SilentlyContinue)) {
            if (Test-IsLink $item) { $links.Add($item); continue }
            if ($item.PSIsContainer) { $queue.Enqueue($item.FullName) } else { $files.Add($item) }
        }
    }
    return [pscustomobject]@{ Files = $files.ToArray(); Links = $links.ToArray() }
}

function Get-FolderHash {
    param([string]$Folder)

    $prefix = $Folder.TrimEnd('\').Length + 1
    $lines = @((Get-FolderFiles -Folder $Folder).Files | ForEach-Object {
        $_.FullName.Substring($prefix).ToLowerInvariant() + '|' + (Get-FileSha256 $_.FullName)
    } | Sort-Object)
    $sha = [Security.Cryptography.SHA256]::Create()
    try { return ([BitConverter]::ToString($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($lines -join "`n"))) -replace '-', '') }
    finally { $sha.Dispose() }
}

function Move-FolderExact {
    param([string]$Source, [string]$Destination)

    if ([IO.Path]::GetPathRoot($Source) -ieq [IO.Path]::GetPathRoot($Destination)) {
        # A rename: it either moves everything or nothing.
        [IO.Directory]::Move($Source, $Destination)
        return
    }
    $before = Get-FolderHash -Folder $Source
    Copy-Item -LiteralPath $Source -Destination $Destination -Recurse -Force -ErrorAction Stop
    if ((Get-FolderHash -Folder $Destination) -ne $before) { throw 'the copy does not match; the folder was left in place' }
    Remove-Item -LiteralPath $Source -Recurse -Force -ErrorAction Stop
}

function Remove-FolderLinks {
    param([string]$Folder)

    # Deletes the link, never what it points at.
    foreach ($link in (Get-FolderFiles -Folder $Folder).Links) {
        if ($link.PSIsContainer) { [IO.Directory]::Delete($link.FullName) } else { [IO.File]::Delete($link.FullName) }
    }
}

function Move-FolderToQuarantine {
    param([string]$Path)

    Ensure-Quarantine
    $destination = Get-QuarantinePath ((Split-Path -Path $Path -Leaf) + '.quarantine')
    # A copy to another drive would follow links, a rename does not.
    $sameDrive = ([IO.Path]::GetPathRoot($Path) -ieq [IO.Path]::GetPathRoot($destination))
    if (-not $sameDrive) { Remove-FolderLinks -Folder $Path }
    Move-FolderExact -Source $Path -Destination $destination
    if ($sameDrive) { Remove-FolderLinks -Folder $destination }

    # Nothing in the quarantine folder may start with a double-click.
    foreach ($file in (Get-FolderFiles -Folder $destination).Files) {
        try { [IO.File]::Move($file.FullName, $file.FullName + '.quarantine') } catch { }
    }
    return $destination
}

function Restore-QuarantinedFolder {
    param([string]$Backup, [string]$Original)

    if (Test-Path -LiteralPath $Original) { throw 'original path already exists' }
    foreach ($file in (Get-FolderFiles -Folder $Backup).Files) {
        if ($file.Name -like '*.quarantine') {
            [IO.File]::Move($file.FullName, $file.FullName.Substring(0, $file.FullName.Length - '.quarantine'.Length))
        }
    }
    $parent = Split-Path -Parent $Original
    if ($parent -and -not (Test-Path -LiteralPath $parent)) { New-Item -ItemType Directory -Path $parent -Force | Out-Null }
    Move-FolderExact -Source $Backup -Destination $Original
}

function New-ActionResult {
    param($Finding, [string]$Original, [string]$Kind = '')

    if (-not $Kind) { $Kind = $Finding.Category }
    return [pscustomobject]@{
        Time     = (Get-Date).ToString('s')
        Rule     = $Finding.Rule
        Severity = $Finding.Severity
        Kind     = $Kind
        Original = $Original
        Backup   = ''
        Sha256   = $Finding.Sha256
        Result   = 'failed'
        Note     = ''
        Finding  = $Finding.Target
        After    = ''
    }
}

function Set-RepairResult {
    param($Result, [string]$Original, [string]$Backup)

    $Result.Kind = 'RepairedFile'
    $Result.Original = $Original
    $Result.Backup = $Backup
    $Result.Sha256 = Get-FileSha256 $Backup
    $Result.After = Get-FileSha256 $Original
    $Result.Result = 'repaired'
}

function Move-PathToQuarantine {
    param($Result, [string]$Path)

    # A folder that was already moved takes the files inside it along.
    if (-not (Test-Path -LiteralPath $Path)) {
        foreach ($done in $script:Actions) {
            if ($done.Result -ne 'quarantined') { continue }
            if (($Path + '\').StartsWith($done.Original.TrimEnd('\') + '\', [StringComparison]::OrdinalIgnoreCase)) {
                $Result.Kind = 'Covered'
                $Result.Result = 'covered'
                $Result.Note = 'already moved with ' + (Split-Path -Leaf $done.Original)
                return
            }
        }
        throw 'file no longer exists'
    }
    if (-not (Test-SafeToMove $Path)) { throw 'protected location; left in place' }

    if (Test-Path -LiteralPath $Path -PathType Container) {
        $stopped = @(Stop-FolderProcesses -Folder $Path)
        $Result.Backup = Move-FolderToQuarantine -Path $Path
        $Result.Kind = 'Folder'
        $Result.Sha256 = Get-FolderHash -Folder $Result.Backup
    } else {
        $stopped = @(Stop-OwningProcess -Path $Path)
        $Result.Backup = Move-FileToQuarantine -Path $Path
        $Result.Kind = 'File'
        $hash = Get-FileSha256 $Result.Backup
        if ($hash) { $Result.Sha256 = $hash }
    }
    if ($stopped.Count -gt 0) { $Result.Note = 'stopped process: ' + ($stopped -join ', ') }
    $Result.Result = 'quarantined'
}

function Stop-FolderProcesses {
    param([string]$Folder)

    $stopped = @()
    $prefix = $Folder.TrimEnd('\') + '\'
    foreach ($process in @(Get-Process -ErrorAction SilentlyContinue)) {
        $path = ''
        try { $path = [string]$process.Path } catch { continue }
        if (-not $path -or -not $path.StartsWith($prefix, [StringComparison]::OrdinalIgnoreCase)) { continue }
        try {
            Stop-Process -Id $process.Id -Force -ErrorAction Stop
            [void]$process.WaitForExit(3000)
            $stopped += $process.ProcessName
        } catch { }
    }
    return $stopped
}

function Stop-FoundProcess {
    param($Finding, $Result)

    $Result.Kind = 'Process'
    $process = Get-Process -Id $Finding.Data.ProcessId -ErrorAction SilentlyContinue
    $wanted = ([string]$Finding.Data.ProcessName) -replace '(?i)\.exe$', ''
    $same = $process -and ($process.ProcessName -ieq $wanted)
    if ($same -and $Finding.Data.Started) {
        try { $same = ($process.StartTime.Ticks -eq $Finding.Data.Started) } catch { }
    }
    if (-not $same) {
        $Result.Result = 'stopped'
        $Result.Note = 'it had already ended'
        return
    }

    $path = ''
    try { $path = [string]$process.Path } catch { }
    Stop-Process -Id $process.Id -Force -ErrorAction Stop
    [void]$process.WaitForExit(5000)
    $Result.Result = 'stopped'

    # Take the program too, but only an unsigned one in a user folder. Signed
    # hosts such as powershell.exe or a browser are not the malware.
    if ($Finding.Rule -eq 'BROWSER-LAUNCH-FLAG') { return }
    if ($path -match '(?i)\\(appdata|programdata|temp|users\\public|downloads)\\' -and
        (Test-Path -LiteralPath $path) -and -not (Test-IsSigned $path)) {
        $extra = New-ActionResult -Finding $Finding -Original $path
        $extra.Sha256 = ''
        try { Move-PathToQuarantine -Result $extra -Path $path } catch { $extra.Note = $_.Exception.Message }
        $script:Actions.Add($extra) | Out-Null
    }
}

function Remove-ForcedExtension {
    param($Finding, $Result)

    $key = [string]$Finding.Data.Key
    $id = [string]$Finding.Data.Id

    if ($Finding.Data.Browser -eq 'Firefox') {
        $url = [string]$Finding.Data.Url
        $backup = Edit-FileText -Path $key -Edit {
            param($text)
            # policies.json is UTF-8, and it was read one byte per character.
            $utf8 = New-Object Text.UTF8Encoding($false)
            $latin = [Text.Encoding]::GetEncoding(28591)
            $json = ($utf8.GetString($latin.GetBytes($text))).TrimStart([char]0xFEFF) | ConvertFrom-Json
            if ($Finding.Data.Source -eq 'Extensions.Install') {
                $json.policies.Extensions.Install = @($json.policies.Extensions.Install | Where-Object { $_ -ne $url })
            } else {
                $json.policies.ExtensionSettings.PSObject.Properties.Remove($id)
            }
            $latin.GetString($utf8.GetBytes((ConvertTo-Json -InputObject $json -Depth 30)))
        }
        Set-RepairResult -Result $Result -Original $key -Backup $backup
        return
    }

    $item = Get-Item -LiteralPath $key -ErrorAction Stop
    if ($Finding.Data.Source -eq 'ExtensionSettings') {
        $Result.Backup = Save-RegistryValue -Path $key -Name ''
        $json = [string]$item.GetValue('') | ConvertFrom-Json
        $json.PSObject.Properties.Remove($id)
        Set-RegistryValueTyped -Path $key -Name '' -Type 'String' -Value @(ConvertTo-Json -InputObject $json -Depth 30 -Compress)
    } else {
        $name = @($item.GetValueNames() | Where-Object { $_ -and (([string]$item.GetValue($_)) -split ';', 2)[0].Trim() -eq $id }) | Select-Object -First 1
        if (-not $name) { throw 'the policy entry is already gone' }
        $Result.Backup = Save-RegistryValue -Path $key -Name $name
        Remove-ItemProperty -LiteralPath $key -Name $name -Force -ErrorAction Stop
    }
    $Result.Kind = 'RegistryValue'
    $Result.Sha256 = Get-FileSha256 $Result.Backup
    $Result.Result = 'removed'
    $Result.Note = 'the browser removes the extension the next time it starts'
}

function Enable-Defender {
    param($Result)

    $Result.Kind = 'Defender'
    $policy = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender'
    $cleared = @()
    foreach ($pair in @(@($policy, 'DisableAntiSpyware'), @($policy, 'DisableAntiVirus'), @("$policy\Real-Time Protection", 'DisableRealtimeMonitoring'))) {
        if (-not (Test-Path -LiteralPath $pair[0])) { continue }
        if ((Get-Item -LiteralPath $pair[0]).GetValueNames() -notcontains $pair[1]) { continue }
        Remove-ItemProperty -LiteralPath $pair[0] -Name $pair[1] -Force -ErrorAction Stop
        $cleared += $pair[1]
    }
    try { Start-Service -Name 'WinDefend' -ErrorAction Stop } catch { }
    try { Set-MpPreference -DisableRealtimeMonitoring $false -ErrorAction Stop } catch { }

    $status = $null
    try { $status = Get-MpComputerStatus -ErrorAction Stop } catch { }
    if ($cleared.Count -gt 0) { $Result.Note = 'removed policy: ' + ($cleared -join ', ') + '. ' }
    if (-not $status -or -not $status.RealTimeProtectionEnabled) {
        throw ($Result.Note + 'Defender did not start. Reboot, then open Windows Security and turn it on there')
    }
    $Result.Result = 'enabled'
}

function Set-DefenderExclusion {
    param([ValidateSet('Path', 'Process', 'Extension')][string]$Kind, [string]$Value, [switch]$Remove)

    $arguments = @{ ('Exclusion' + $Kind) = $Value; ErrorAction = 'Stop' }
    if ($Remove) { Remove-MpPreference @arguments } else { Add-MpPreference @arguments }
}

function Set-DefenderCloud {
    param([int]$Maps, [int]$Samples)
    Set-MpPreference -MAPSReporting $Maps -SubmitSamplesConsent $Samples -Force -ErrorAction Stop
}

function Save-DefenderRecord {
    param([hashtable]$Record)

    Ensure-Quarantine
    $file = Get-QuarantinePath 'defender_setting.json'
    [IO.File]::WriteAllText($file, (ConvertTo-Json -InputObject $Record), (New-Object Text.UTF8Encoding($false)))
    return $file
}

function Restore-DefenderRecord {
    param([string]$BackupPath)

    $record = Get-Content -LiteralPath $BackupPath -Raw -Encoding UTF8 | ConvertFrom-Json
    if ($record.Kind -eq 'Cloud') {
        Set-DefenderCloud -Maps ([int]$record.Maps) -Samples ([int]$record.Samples)
    } elseif (@('Path', 'Process', 'Extension') -contains $record.Kind -and $record.Value) {
        Set-DefenderExclusion -Kind $record.Kind -Value $record.Value
    } else { throw 'unexpected content in the Defender backup' }
}

function Remove-DefenderExclusion {
    param($Finding, $Result)

    $kind = [string]$Finding.Data.Kind
    $value = [string]$Finding.Data.Value
    $Result.Kind = 'DefenderSetting'
    $Result.Original = '{0} exclusion :: {1}' -f $kind, $value

    $Result.Backup = Save-DefenderRecord @{ Kind = $kind; Value = $value }
    $Result.Sha256 = Get-FileSha256 $Result.Backup
    Set-DefenderExclusion -Kind $kind -Value $value -Remove

    # A policy can put the entry straight back, so look again.
    $after = Get-DefenderPreference
    if ($after -and @($after.('Exclusion' + $kind)) -contains $value) {
        throw 'Defender still lists the exclusion; a policy or another program sets it again'
    }
    $Result.Result = 'removed'
}

function Get-AffectedApps {
    param([object[]]$Targets)

    $apps = New-Object System.Collections.Generic.List[string]
    $map = @(
        @('(?i)\\Google\\Chrome\\', 'chrome'), @('(?i)\\Microsoft\\Edge\\', 'msedge'),
        @('(?i)\\BraveSoftware\\', 'brave'), @('(?i)\\Vivaldi\\', 'vivaldi'), @('(?i)\\Mozilla\\Firefox\\', 'firefox'),
        @('(?i)\\DiscordPTB\\', 'DiscordPTB'), @('(?i)\\DiscordCanary\\', 'DiscordCanary'),
        @('(?i)\\DiscordDevelopment\\', 'DiscordDevelopment'), @('(?i)\\Discord\\app-', 'Discord'),
        @('(?i)\\\.vscode\\', 'Code'), @('(?i)\\\.vscode-insiders\\', 'Code - Insiders'), @('(?i)\\\.cursor\\', 'Cursor'),
        @('(?i)\\\.windsurf\\', 'Windsurf'), @('(?i)\\\.antigravity\\', 'Antigravity'), @('(?i)\\\.positron\\', 'Positron')
    )
    foreach ($target in $Targets) {
        if (@('Quarantine', 'RepairDiscord') -notcontains $target.Action) { continue }
        foreach ($pair in $map) {
            if ($target.Target -match $pair[0] -and -not $apps.Contains($pair[1])) { $apps.Add($pair[1]) }
        }
    }
    return @($apps.ToArray() | Where-Object { Get-Process -Name $_ -ErrorAction SilentlyContinue })
}

function Close-AffectedApps {
    param([string[]]$Names)

    # Ask nicely first. Browsers and Discord restore themselves, so they are
    # stopped if they hang on. An editor may hold unsaved work and is not.
    $forceable = @('chrome', 'msedge', 'brave', 'vivaldi', 'firefox', 'Discord', 'DiscordPTB', 'DiscordCanary', 'DiscordDevelopment')
    foreach ($name in $Names) {
        $running = @(Get-Process -Name $name -ErrorAction SilentlyContinue)
        foreach ($process in $running) { try { [void]$process.CloseMainWindow() } catch { } }
        $deadline = (Get-Date).AddSeconds(6)
        while ((Get-Date) -lt $deadline -and (Get-Process -Name $name -ErrorAction SilentlyContinue)) { Start-Sleep -Milliseconds 300 }
        if (-not (Get-Process -Name $name -ErrorAction SilentlyContinue)) { continue }
        if ($forceable -contains $name) {
            Get-Process -Name $name -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
            Start-Sleep -Milliseconds 500
        } else {
            Write-InfoLine ('{0} is still open. Close it yourself if a file cannot be moved.' -f $name) 'Yellow'
        }
    }
}

#endregion

#region quarantine and restore

function Ensure-Quarantine {
    if (-not (Test-Path -LiteralPath $script:QuarantineDir)) {
        New-Item -ItemType Directory -Path $script:QuarantineDir -Force | Out-Null
    }
}

function Get-QuarantinePath {
    param([string]$Name)

    $path = Join-Path $script:QuarantineDir $Name
    if (-not (Test-Path -LiteralPath $path)) { return $path }

    $base  = [IO.Path]::GetFileNameWithoutExtension($Name)
    $ext   = [IO.Path]::GetExtension($Name)
    $index = 1
    while (Test-Path -LiteralPath $path) {
        $path = Join-Path $script:QuarantineDir ('{0}_{1}{2}' -f $base, $index, $ext)
        $index++
    }
    return $path
}

function Move-FileToQuarantine {
    param([string]$Path)

    if (-not (Test-Path -LiteralPath $Path)) { throw 'file no longer exists' }
    Ensure-Quarantine

    $leaf = Split-Path -Path $Path -Leaf
    $dest = Get-QuarantinePath ($leaf + '.quarantine')
    Move-Item -LiteralPath $Path -Destination $dest -Force -ErrorAction Stop
    return $dest
}

function Export-RegistryKey {
    param([string]$PSPath, [string]$Label)

    Ensure-Quarantine
    $safe = ($Label -replace '[^A-Za-z0-9._-]', '_')
    $file = Get-QuarantinePath ('registry_{0}.reg' -f $safe)

    $regPath = Get-RegPath $PSPath
    & reg.exe export $regPath $file /y 2>&1 | Out-Null

    if (Test-Path -LiteralPath $file) { return $file }
    return ''
}

function Export-TaskXml {
    param([string]$Name, [string]$Path)

    Ensure-Quarantine
    $safe = ($Name -replace '[^A-Za-z0-9._-]', '_')
    $file = Get-QuarantinePath ('task_{0}.xml' -f $safe)

    try {
        Export-ScheduledTask -TaskName $Name -TaskPath $Path -ErrorAction Stop | Set-Content -LiteralPath $file -Encoding UTF8
    } catch {
        return ''
    }

    if (Test-Path -LiteralPath $file) { return $file }
    return ''
}

function Export-WmiConsumer {
    param([string]$Name, [string]$Class)

    Ensure-Quarantine
    $safe = ($Name -replace '[^A-Za-z0-9._-]', '_')
    $file = Get-QuarantinePath ('wmi_{0}.txt' -f $safe)

    $lines = New-Object System.Collections.Generic.List[string]
    $lines.Add('WMI consumer removed by MrBeast Discord Scam Remover ' + $script:Version)
    $lines.Add('Class: ' + $Class)
    $lines.Add('Name : ' + $Name)

    try {
        $consumer = Get-CimInstance -Namespace 'root/subscription' -ClassName $Class -Filter ("Name='{0}'" -f $Name) -ErrorAction Stop
        foreach ($property in $consumer.CimInstanceProperties) {
            if ($property.Name -in @('CimClass', 'CimInstanceProperties', 'CimSystemProperties')) { continue }
            $lines.Add(('{0}: {1}' -f $property.Name, $property.Value))
        }
    } catch { }

    $lines | Set-Content -LiteralPath $file -Encoding UTF8
    return $file
}

function Stop-OwningProcess {
    param([string]$Path)

    $stopped = @()
    try {
        foreach ($process in @(Get-Process -ErrorAction SilentlyContinue)) {
            $processPath = ''
            try { $processPath = $process.Path } catch { continue }
            if (-not $processPath) { continue }
            if ($processPath -ieq $Path) {
                Stop-Process -Id $process.Id -Force -ErrorAction Stop
                $stopped += $process.ProcessName
            }
        }
    } catch { }

    return $stopped
}

function Invoke-Finding {
    param($Finding)

    $result = New-ActionResult -Finding $Finding -Original $Finding.Target
    $data = @{}
    if ($Finding.Data) { $data = $Finding.Data }

    try {
        switch ($Finding.Action) {

            'Quarantine' {
                $paths = @($Finding.Target)
                if ($data.Paths) { $paths = @($data.Paths) }

                # One manifest row per path, so each one can be restored.
                for ($index = 1; $index -lt $paths.Count; $index++) {
                    $extra = New-ActionResult -Finding $Finding -Original $paths[$index]
                    $extra.Sha256 = ''
                    try { Move-PathToQuarantine -Result $extra -Path $paths[$index] } catch { $extra.Note = $_.Exception.Message }
                    $script:Actions.Add($extra) | Out-Null
                }
                $result.Original = $paths[0]
                Move-PathToQuarantine -Result $result -Path $paths[0]
            }

            'ClearClipboard' {
                $text = ''
                if ($data.ContainsKey('Text')) { $text = [string]$data.Text }
                if (-not $text) {
                    try { $text = [string](Get-Clipboard -Raw -ErrorAction Stop) } catch { $text = '' }
                }

                Ensure-Quarantine
                $file = Get-QuarantinePath 'clipboard_lure.txt'
                $utf8 = New-Object System.Text.UTF8Encoding($false)
                [IO.File]::WriteAllText($file, $text, $utf8)
                $result.Backup = $file
                $result.Sha256 = Get-FileSha256 $file

                if (-not (Clear-ClipboardText)) { throw 'could not clear the clipboard' }

                $result.Kind = 'Clipboard'
                $result.Result = 'cleared'
                $result.Note = 'copy saved in quarantine; clipboard cleared and not put back on restore'
            }

            'RemoveValue' {
                $result.Kind = 'RegistryValue'
                $result.Original = '{0} :: {1}' -f (Get-ProviderPath $data.Path), $data.Name
                $item = Get-Item -LiteralPath $data.Path -ErrorAction Stop
                if ($item.GetValueNames() -notcontains $data.Name) {
                    $result.Kind = 'Covered'
                    $result.Result = 'covered'
                    $result.Note = 'the value is already gone'
                } else {
                    $result.Backup = Save-RegistryValue -Path $data.Path -Name $data.Name
                    $result.Sha256 = Get-FileSha256 $result.Backup
                    Remove-ItemProperty -LiteralPath $data.Path -Name $data.Name -Force -ErrorAction Stop
                    $result.Result = 'removed'
                }
            }

            'SetValue' {
                $result.Kind = 'RegistryValue'
                $result.Original = '{0} :: {1}' -f (Get-ProviderPath $data.Path), $data.Name
                $result.Backup = Save-RegistryValue -Path $data.Path -Name $data.Name
                $result.Sha256 = Get-FileSha256 $result.Backup
                Set-RegistryValueTyped -Path $data.Path -Name $data.Name -Type $data.Type -Value @($data.Value)
                $result.Result = 'repaired'
                $result.Note = 'Windows default restored'
            }

            'RemoveKey' {
                $result.Kind = 'RegistryKey'
                $result.Backup = Export-RegistryKey -PSPath $data.Path -Label $Finding.Rule
                if (-not $result.Backup) { throw 'could not back up the key; left in place' }
                $result.Sha256 = Get-FileSha256 $result.Backup
                Remove-Item -LiteralPath $data.Path -Recurse -Force -ErrorAction Stop
                $result.Result = 'removed'
            }

            'RemoveForcedExtension' { Remove-ForcedExtension -Finding $Finding -Result $result }

            'RemovePolicyScript' {
                $backup = Edit-FileText -Path $data.Path -Edit {
                    param($text)
                    Remove-PolicyScriptEntry -Text $text -Section $data.Section -Index $data.Index
                }
                Set-RepairResult -Result $result -Original $data.Path -Backup $backup

                $gpt = Join-Path (Split-Path -Parent (Split-Path -Parent (Split-Path -Parent $data.Path))) 'gpt.ini'
                $extra = New-ActionResult -Finding $Finding -Original $gpt
                try {
                    $copy = Update-PolicyVersion -ScriptsIni $data.Path
                    if ($copy) {
                        Set-RepairResult -Result $extra -Original $gpt -Backup $copy
                        $script:Actions.Add($extra) | Out-Null
                    }
                } catch { $result.Note = 'run gpupdate /force to apply the change' }
            }

            'UnregisterTask' {
                $result.Kind = 'ScheduledTask'
                $result.Original = $data.Path + $data.Name
                $result.Backup = Export-TaskXml -Name $data.Name -Path $data.Path
                if (-not $result.Backup) { throw 'could not back up the task; left in place' }
                $result.Sha256 = Get-FileSha256 $result.Backup
                try { Stop-ScheduledTask -TaskName $data.Name -TaskPath $data.Path -ErrorAction Stop } catch { }
                Unregister-ScheduledTask -TaskName $data.Name -TaskPath $data.Path -Confirm:$false -ErrorAction Stop
                $result.Result = 'unregistered'
            }

            'DisableService' {
                $key = 'HKLM:\SYSTEM\CurrentControlSet\Services\' + $data.Name
                $result.Kind = 'RegistryValue'
                $result.Original = $key + ' :: Start'
                $result.Backup = Save-RegistryValue -Path $key -Name 'Start'
                $result.Sha256 = Get-FileSha256 $result.Backup
                Set-Service -Name $data.Name -StartupType Disabled -ErrorAction Stop
                $result.Result = 'disabled'
                try { Stop-Service -Name $data.Name -Force -ErrorAction Stop } catch { $result.Note = 'it stops for good after a reboot' }
            }

            'RemoveHostsLine' {
                # One line can name two bad domains; the first pass removes it.
                $current = (Read-TextExact -Path $data.Path).Text
                if ((Remove-HostsLine -Text $current -Line $data.Line) -ceq $current) {
                    $result.Kind = 'Covered'
                    $result.Result = 'covered'
                    $result.Note = 'the line is already gone'
                } else {
                    $backup = Edit-FileText -Path $data.Path -Edit { param($text) Remove-HostsLine -Text $text -Line $data.Line }
                    Set-RepairResult -Result $result -Original $data.Path -Backup $backup
                }
            }

            'RemoveHistoryLine' {
                $backup = Edit-FileText -Path $data.Path -Edit {
                    param($text)
                    Remove-HistoryEntries -Text $text -Entries $data.Entries
                }
                Set-RepairResult -Result $result -Original $data.Path -Backup $backup
                $result.Note = 'a copy of the full history is in quarantine'
            }

            'RepairDiscord' {
                $backup = Edit-FileText -Path $Finding.Target -Edit { "module.exports = require('./core.asar');" }
                Set-RepairResult -Result $result -Original $Finding.Target -Backup $backup
                if (-not (Test-Path -LiteralPath (Join-Path (Split-Path -Parent $Finding.Target) 'core.asar'))) {
                    $result.Note = 'core.asar is missing; reinstall Discord from discord.com'
                }
            }

            'RepairScript' {
                $clean = Remove-WormBlock (Read-TextExact -Path $Finding.Target).Text
                if (-not $clean.Trim() -or (Test-KongTukeScriptBlock $clean)) {
                    # Nothing of the user's own is left, or the block is broken.
                    Move-PathToQuarantine -Result $result -Path $Finding.Target
                } else {
                    $backup = Edit-FileText -Path $Finding.Target -Edit { param($text) Remove-WormBlock $text }
                    Set-RepairResult -Result $result -Original $Finding.Target -Backup $backup
                }
            }

            'RepairProject' {
                $backup = Edit-FileText -Path $Finding.Target -Edit { param($text) Remove-BadBuildCommand $text }
                Set-RepairResult -Result $result -Original $Finding.Target -Backup $backup
            }

            'RepairShortcut' {
                $shell = New-Object -ComObject WScript.Shell
                try {
                    $shortcut = $shell.CreateShortcut($Finding.Target)
                    $clean = Remove-BrowserLaunchFlags ([string]$shortcut.Arguments)
                    if ($clean -ceq [string]$shortcut.Arguments) { throw 'nothing to repair; the shortcut changed since the scan' }
                    $backup = Backup-FileCopy -Path $Finding.Target
                    $shortcut.Arguments = $clean
                    $shortcut.Save()
                } finally { [void][Runtime.InteropServices.Marshal]::FinalReleaseComObject($shell) }
                Set-RepairResult -Result $result -Original $Finding.Target -Backup $backup
            }

            'StopProcess' { Stop-FoundProcess -Finding $Finding -Result $result }

            'FlushDns' {
                Clear-DnsClientCache -ErrorAction Stop
                $result.Kind = 'Dns'
                $result.Result = 'cleared'
            }

            'EnableDefender' { Enable-Defender -Result $result }

            'RemoveExclusion' { Remove-DefenderExclusion -Finding $Finding -Result $result }

            'RestoreDefenderCloud' {
                $result.Kind = 'DefenderSetting'
                $result.Backup = Save-DefenderRecord @{ Kind = 'Cloud'; Maps = $data.Maps; Samples = $data.Samples }
                $result.Sha256 = Get-FileSha256 $result.Backup
                Set-DefenderCloud -Maps 2 -Samples 1
                $result.Result = 'enabled'
            }

            'RemoveWmiConsumer' {
                $name  = $data.Name
                $class = $data.Class

                $result.Backup = Export-WmiConsumer -Name $name -Class $class

                $consumer = Get-CimInstance -Namespace 'root/subscription' -ClassName $class -Filter ("Name='{0}'" -f $name) -ErrorAction Stop

                try {
                    Get-CimInstance -Namespace 'root/subscription' -ClassName '__FilterToConsumerBinding' -ErrorAction SilentlyContinue |
                        Where-Object { $_.Consumer -match [regex]::Escape($name) } |
                        Remove-CimInstance -ErrorAction SilentlyContinue
                } catch { }

                Remove-CimInstance -InputObject $consumer -ErrorAction Stop

                try {
                    Get-CimInstance -Namespace 'root/subscription' -ClassName '__EventFilter' -ErrorAction Stop |
                        Where-Object { $_.Name -eq $name } |
                        Remove-CimInstance -ErrorAction SilentlyContinue
                } catch { }

                $result.Kind = 'WmiConsumer'
                $result.Result = 'removed'
            }

            default {
                $result.Note = 'action not automated'
                $result.Result = 'skipped'
            }
        }
    } catch {
        $result.Note = $_.Exception.Message
    }

    $script:Actions.Add($result) | Out-Null
    return $result
}

function Show-RemovalPlan {
    param($Targets, [string]$Title = 'What I will remove and repair')

    Write-Section $Title

    $index = 1
    foreach ($target in $Targets) {
        Write-Host ('   {0}. {1}' -f $index, $target.Title) -ForegroundColor White
        Write-Host ('      {0}' -f (Format-ShortPath $target.Target)) -ForegroundColor Gray
        Write-Host ('      {0}' -f $target.ActionLabel) -ForegroundColor DarkCyan
        $index++
    }
}

function Write-Manifest {
    if ($script:Actions.Count -eq 0) { return }

    $file = Join-Path $script:QuarantineDir 'manifest.csv'
    $script:Actions | Export-Csv -LiteralPath $file -NoTypeInformation -Encoding UTF8
    Write-InfoLine ('Manifest: ' + $file)
}

function Write-QuarantineReadme {
    $file = Join-Path $script:QuarantineDir 'README.txt'

    $lines = New-Object System.Collections.Generic.List[string]
    $lines.Add('MrBeast Discord Scam Remover ' + $script:Version)
    $lines.Add('Quarantine from ' + (Get-Date).ToString('yyyy-MM-dd HH:mm:ss'))
    $lines.Add('')
    $lines.Add('Files ending in .quarantine were moved out of their original folders.')
    $lines.Add('They cannot run from here. manifest.csv lists where each one came from.')
    $lines.Add('A whole folder keeps its shape, and every file in it gets the same ending.')
    $lines.Add('Files ending in .original.quarantine are copies from before a repair.')
    $lines.Add('')
    $lines.Add('Open report.html in a browser for a readable summary of the scan and')
    $lines.Add('what was removed or repaired. report.json carries the same data for scripts.')
    $lines.Add('The report also shows the verification result from after the cleanup.')
    $lines.Add('')
    $lines.Add('value_*.json and .reg files are registry backups. .xml files are')
    $lines.Add('scheduled task backups. .txt files hold WMI consumer details and copies')
    $lines.Add('of clipboard lures. Those two are never put back automatically.')
    $lines.Add('')
    $lines.Add('To undo the cleanup, run MrBeast-Discord-Scam-Remover.cmd again.')
    $lines.Add('It will see this folder and ask whether it should restore it.')
    $lines.Add('Restore checks each backup against the SHA-256 in manifest.csv and refuses')
    $lines.Add('anything that changed since then. Stopped processes are not started again.')
    $lines.Add('')
    $lines.Add('If you are sure this is malware, answer yes when the tool asks to delete')
    $lines.Add('this folder. That is permanent, and it deletes the backups too.')
    $lines.Add('')
    $lines.Add('Nothing here is uploaded anywhere.')

    try {
        $lines | Set-Content -LiteralPath $file -Encoding UTF8
    } catch { }
}

function Remove-QuarantineRun {
    if (-not (Test-Path -LiteralPath $script:QuarantineDir)) { return $false }

    Remove-Item -LiteralPath $script:QuarantineDir -Recurse -Force -ErrorAction Stop

    $left = @(Get-ChildItem -LiteralPath $script:QuarantineRoot -Force -ErrorAction SilentlyContinue)
    if ($left.Count -eq 0) {
        Remove-Item -LiteralPath $script:QuarantineRoot -Force -ErrorAction SilentlyContinue
    }
    return $true
}

function Get-NewestQuarantineManifest {
    if (-not (Test-Path -LiteralPath $script:QuarantineRoot)) { return $null }

    return Get-ChildItem -LiteralPath $script:QuarantineRoot -Filter 'manifest*.csv' -File -Recurse -ErrorAction SilentlyContinue |
        Sort-Object LastWriteTime -Descending |
        Select-Object -First 1
}

function Get-RestoreBackup {
    param($Row, [string]$Prefix)

    # Every backup must sit in this quarantine folder and still have the hash
    # that was written down when it was made.
    if (-not $Row.Backup -or -not (Test-Path -LiteralPath $Row.Backup)) { throw 'backup missing' }
    $path = [IO.Path]::GetFullPath($Row.Backup)
    if (-not $path.StartsWith($Prefix, [StringComparison]::OrdinalIgnoreCase)) { throw 'backup is outside this quarantine folder' }
    if ($Row.Sha256) {
        if ($Row.Kind -eq 'Folder') { $actual = Get-FolderHash -Folder $path } else { $actual = Get-FileSha256 $path }
        if (-not $actual -or $actual -ne $Row.Sha256) { throw 'quarantine file changed since it was quarantined' }
    }
    return $path
}

function Invoke-Restore {
    param([string]$ManifestPath)

    if (-not $ManifestPath) {
        $manifest = Get-NewestQuarantineManifest
        if ($manifest) { $ManifestPath = $manifest.FullName }
    }

    if (-not $ManifestPath -or -not (Test-Path -LiteralPath $ManifestPath)) {
        Write-InfoLine 'No quarantine manifest found. Nothing to restore.' 'Yellow'
        return
    }

    $ManifestPath = [IO.Path]::GetFullPath($ManifestPath)
    Write-Section ('Restoring ' + (Split-Path -Path $ManifestPath -Leaf))

    $quarantineFolder = [IO.Path]::GetFullPath((Split-Path -Parent $ManifestPath)).TrimEnd('\')
    $quarantinePrefix = $quarantineFolder + '\'

    $rows = @(Import-Csv -LiteralPath $ManifestPath)
    if ($rows.Count -eq 0) {
        Write-InfoLine 'The manifest is empty. Nothing to restore.' 'Yellow'
        return
    }

    $restored = 0
    $failed = 0
    $kept = 0

    # Last change first. A file that was repaired twice goes back step by step.
    [Array]::Reverse($rows)

    foreach ($row in $rows) {
        if (@('failed', 'skipped', 'covered') -contains $row.Result) { continue }
        try {
            switch ($row.Kind) {
                'File' {
                    $backupPath = Get-RestoreBackup -Row $row -Prefix $quarantinePrefix
                    if (Test-Path -LiteralPath $row.Original) { throw 'original path already exists' }

                    $parent = Split-Path -Parent $row.Original
                    if ($parent -and -not (Test-Path -LiteralPath $parent)) {
                        New-Item -ItemType Directory -Path $parent -Force | Out-Null
                    }

                    Move-Item -LiteralPath $backupPath -Destination $row.Original -Force -ErrorAction Stop
                    Write-Host ('   [RESTORED] {0}' -f (Format-ShortPath $row.Original)) -ForegroundColor Green
                    $restored++
                }
                'Folder' {
                    $backupPath = Get-RestoreBackup -Row $row -Prefix $quarantinePrefix
                    Restore-QuarantinedFolder -Backup $backupPath -Original $row.Original
                    Write-Host ('   [RESTORED] {0}' -f (Format-ShortPath $row.Original)) -ForegroundColor Green
                    $restored++
                }
                'RepairedFile' {
                    $backupPath = Get-RestoreBackup -Row $row -Prefix $quarantinePrefix
                    if ((Test-Path -LiteralPath $row.Original) -and (Get-FileSha256 $row.Original) -ne $row.After) {
                        throw 'the file changed after the repair; the backup stays in the quarantine folder'
                    }
                    Restore-RepairedFile -Backup $backupPath -Original $row.Original
                    Write-Host ('   [RESTORED] {0}' -f (Format-ShortPath $row.Original)) -ForegroundColor Green
                    $restored++
                }
                { $_ -eq 'RegistryValue' -or $_ -eq 'RegistryKey' } {
                    $backupPath = Get-RestoreBackup -Row $row -Prefix $quarantinePrefix
                    if ($backupPath -like '*.json') {
                        Restore-RegistryValue -BackupPath $backupPath
                    } else {
                        & reg.exe import $backupPath 2>&1 | Out-Null
                        if ($LASTEXITCODE -ne 0) { throw 'reg import failed' }
                    }
                    Write-Host ('   [IMPORTED] {0}' -f (Format-ShortPath $row.Original)) -ForegroundColor Green
                    $restored++
                }
                'DefenderSetting' {
                    $backupPath = Get-RestoreBackup -Row $row -Prefix $quarantinePrefix
                    Restore-DefenderRecord -BackupPath $backupPath
                    Write-Host ('   [RESTORED] {0}' -f $row.Original) -ForegroundColor Green
                    $restored++
                }
                'ScheduledTask' {
                    $backupPath = Get-RestoreBackup -Row $row -Prefix $quarantinePrefix
                    $xml = Get-Content -LiteralPath $backupPath -Raw
                    $taskName = Split-Path -Path $row.Original -Leaf
                    $taskPath = Split-Path -Path $row.Original -Parent
                    if (-not $taskPath) { $taskPath = '\' }
                    Register-ScheduledTask -Xml $xml -TaskName $taskName -TaskPath $taskPath -Force -ErrorAction Stop | Out-Null
                    Write-Host ('   [REGISTERED] {0}' -f $row.Original) -ForegroundColor Green
                    $restored++
                }
                'Clipboard' {
                    if ($row.Backup -and (Test-Path -LiteralPath $row.Backup)) {
                        Write-Host ('   [KEPT] {0} (clipboard copy, not put back)' -f (Format-ShortPath $row.Backup)) -ForegroundColor Yellow
                        $kept++
                    } else {
                        Write-Host ('   [SKIPPED] {0}: clipboard backup is missing' -f $row.Original) -ForegroundColor Yellow
                    }
                }
                { @('Process', 'Dns', 'Defender') -contains $_ } {
                    Write-Host ('   [LEFT] {0}: nothing to put back' -f (Format-ShortPath $row.Original)) -ForegroundColor DarkGray
                }
                default {
                    throw ('manual restore required for ' + $row.Kind)
                }
            }
        } catch {
            Write-Host ('   [FAILED] {0}: {1}' -f (Format-ShortPath $row.Original), $_.Exception.Message) -ForegroundColor Red
            $failed++
        }
    }

    Write-Host ''
    if ($kept -gt 0) {
        Write-InfoLine ('Restored {0} item(s), kept {1} clipboard backup(s), {2} failed.' -f $restored, $kept, $failed)
        Write-InfoLine 'Clipboard backups stay in the quarantine folder and are never put back automatically.'
    } else {
        Write-InfoLine ('Restored {0} item(s), {1} failed.' -f $restored, $failed)
    }

    if ($failed -eq 0 -and $kept -eq 0) {
        $folder = Split-Path -Parent $ManifestPath
        if ($folder -and $folder.TrimEnd('\') -ne $script:QuarantineRoot.TrimEnd('\')) {
            try {
                Remove-Item -LiteralPath $folder -Recurse -Force -ErrorAction Stop
                Write-InfoLine 'Quarantine folder removed after a clean restore.'
            } catch { }
        }
    } elseif ($kept -gt 0 -and $failed -eq 0) {
        Write-InfoLine 'The quarantine folder was kept because it still holds a clipboard backup.' 'Yellow'
    } else {
        Write-InfoLine 'Some items could not be restored, so the folder was kept.' 'Yellow'
    }
}

function Invoke-CleanupVerification {
    param([string[]]$Checks = @())

    if (-not $Checks -or $Checks.Count -eq 0) {
        $Checks = @($script:VerificationChecks)

        # The deep sweep is the slow part. Repeat it only when it found
        # something that was moved; the other checks cover the usual folders.
        foreach ($finding in $script:Findings) {
            if ($finding.Rule -eq 'DEEP-SWEEP' -and $finding.Removable) {
                $Checks += 'Test-DeepSweep'
                break
            }
        }
    }

    $savedFindings   = $script:Findings
    $savedTargets    = $script:Targets
    $savedBuffer     = $script:CheckBuffer
    $savedCheckOpen  = $script:CheckOpen
    $savedCheckName  = $script:CheckName
    $savedCheckCount = $script:CheckCount
    $savedSilent     = $script:SilentScan

    $remaining = New-Object System.Collections.Generic.List[object]
    $highCount = 0
    $ran = 0
    $errorText = ''

    try {
        $script:Findings    = New-Object System.Collections.Generic.List[object]
        $script:Targets     = @{}
        $script:CheckBuffer = New-Object System.Collections.Generic.List[object]
        $script:CheckOpen   = $false
        $script:SilentScan  = $true

        foreach ($name in $Checks) {
            $command = Get-Command -Name $name -CommandType Function -ErrorAction SilentlyContinue
            if (-not $command) { continue }
            try {
                & $name
                $ran++
            } catch {
                if (-not $errorText) { $errorText = 'check ' + $name + ': ' + $_.Exception.Message }
            }
        }

        foreach ($finding in $script:Findings) {
            if ($finding.Severity -eq 'High') { $highCount++ }
            if (-not $finding.Removable) { continue }
            # Left in place on request, or a trace: not a failed cleanup.
            if ($script:Declined.ContainsKey((Get-FindingKey $finding.Rule $finding.Target))) { continue }
            if ((Get-FindingTier $finding) -eq 'Trace') { continue }
            $remaining.Add([pscustomobject]@{
                Rule        = [string]$finding.Rule
                Severity    = [string]$finding.Severity
                Title       = [string]$finding.Title
                Target      = [string]$finding.Target
                Detail      = [string]$finding.Detail
                ActionLabel = [string]$finding.ActionLabel
            }) | Out-Null
        }
    } catch {
        if (-not $errorText) { $errorText = $_.Exception.Message }
    } finally {
        $script:Findings    = $savedFindings
        $script:Targets     = $savedTargets
        $script:CheckBuffer = $savedBuffer
        $script:CheckOpen   = $savedCheckOpen
        $script:CheckName   = $savedCheckName
        $script:CheckCount  = $savedCheckCount
        $script:SilentScan  = $savedSilent
    }

    $completed = (($errorText -eq '') -and ($ran -gt 0))

    return [pscustomobject]@{
        Ran       = $completed
        Checks    = $ran
        CheckedAt = (Get-Date).ToString('s')
        Clean     = ($completed -and ($remaining.Count -eq 0))
        High      = $highCount
        Remaining = $remaining
        Error     = $errorText
    }
}

function Select-RemovalTargets {
    param([object[]]$Targets)

    # All questions come before the first change. Confirmed items get one
    # question, items that could belong to the user get one each.
    $script:Declined = @{}
    $accepted = New-Object System.Collections.Generic.List[object]
    $fix    = @($Targets | Where-Object { (Get-FindingTier $_) -eq 'Fix' })
    $review = @($Targets | Where-Object { (Get-FindingTier $_) -eq 'Review' })
    $traces = @($Targets | Where-Object { (Get-FindingTier $_) -eq 'Trace' })

    $onlyClipboard = ($fix.Count -gt 0) -and (@($fix | Where-Object { $_.Action -ne 'ClearClipboard' }).Count -eq 0)

    if ($fix.Count -gt 0) {
        if ($onlyClipboard) {
            Show-RemovalPlan -Targets $fix -Title 'What I can clear'
            Write-Host ''
            Write-InfoLine 'A copy of the clipboard lure goes to a quarantine folder, then the clipboard is cleared. Nothing changes until you answer the next question.' 'Gray'
            $question = 'Clear the clipboard lure now? A copy is saved in the quarantine folder first.'
        } else {
            Show-RemovalPlan -Targets $fix
            Write-Host ''
            Write-InfoLine 'Everything gets a backup in a quarantine folder first. Nothing changes until you answer the next question.' 'Gray'
            $question = 'Remove and repair these now? I will block the known C2 addresses and domains too if Windows lets me.'
        }
        if ($script:CanPrompt) {
            if ((Get-Answer $question) -eq 'Y') { foreach ($item in $fix) { $accepted.Add($item) } }
            else { foreach ($item in $fix) { $script:Declined[(Get-FindingKey $item.Rule $item.Target)] = $true } }
        }
    }

    if ($review.Count -gt 0) {
        Show-RemovalPlan -Targets $review -Title 'Worth checking: these could be yours'
        Write-Host ''
        Write-InfoLine 'I ask about each of these. Say yes only if you do not recognise it.' 'Gray'
        $open = $script:CanPrompt -and ((Get-Answer ('Go through the {0} item(s) one by one?' -f $review.Count)) -eq 'Y')
        $number = 0
        foreach ($item in $review) {
            $number++
            $answer = 'N'
            if ($open) {
                Write-Host ''
                Write-Host ('   {0}/{1}  {2}' -f $number, $review.Count, $item.Title) -ForegroundColor White
                Write-Host ('        {0}' -f (Format-ShortPath $item.Target)) -ForegroundColor Gray
                if ($item.Detail) { Write-Host ('        {0}' -f $item.Detail) -ForegroundColor DarkGray }
                $label = $item.ActionLabel
                $answer = Get-Answer ('{0}{1}?' -f $label.Substring(0, 1).ToUpperInvariant(), $label.Substring(1)) 'N'
            }
            if ($answer -eq 'Y') { $accepted.Add($item) } else { $script:Declined[(Get-FindingKey $item.Rule $item.Target)] = $true }
        }
    }

    if ($traces.Count -gt 0) {
        Show-RemovalPlan -Targets $traces -Title 'Leftover traces I can clean'
        Write-Host ''
        Write-InfoLine 'These do nothing by themselves. They show that a lure was pasted or a bad domain was looked up.' 'Gray'
        if ($script:CanPrompt -and (Get-Answer 'Clean these traces? A copy goes to the quarantine folder first.') -eq 'Y') {
            foreach ($item in $traces) { $accepted.Add($item) }
        } else {
            foreach ($item in $traces) { $script:Declined[(Get-FindingKey $item.Rule $item.Target)] = $true }
        }
    }

    return $accepted.ToArray()
}

function Get-OrderedTargets {
    param([object[]]$Targets)

    # Numbered entries in one file go from the last to the first, so the
    # numbers of the ones still waiting stay right.
    foreach ($action in $script:RemedyOrder) {
        $group = @($Targets | Where-Object { $_.Action -eq $action })
        if ($action -eq 'RemovePolicyScript') { $group = @($group | Sort-Object { [int]$_.Data.Index } -Descending) }
        if ($action -eq 'RemoveHistoryLine') { $group = @($group | Sort-Object { [int]@($_.Data.Entries)[0].Index } -Descending) }
        $group
    }
    $Targets | Where-Object { $script:RemedyOrder -notcontains $_.Action }
}

function Write-ActionLine {
    param($Result)

    if (@('failed', 'skipped') -contains $Result.Result) {
        Write-Host ('   [FAILED] {0}' -f (Format-ShortPath $Result.Original)) -ForegroundColor Red
        if ($Result.Note) { Write-Host ('            {0}' -f $Result.Note) -ForegroundColor DarkGray }
        return
    }
    Write-Host ('   [{0}] {1}' -f $Result.Result.ToUpperInvariant(), (Format-ShortPath $Result.Original)) -ForegroundColor Green
    if ($Result.Note) { Write-Host ('            {0}' -f $Result.Note) -ForegroundColor DarkGray }
}

function Invoke-Quarantine {
    $targets = @($script:Findings | Where-Object { $_.Removable })
    if ($targets.Count -eq 0) {
        Write-Host ''
        Write-InfoLine 'There is nothing here to remove or repair.' 'Yellow'
        return
    }

    $accepted = @(Select-RemovalTargets -Targets $targets)

    if (-not $script:CanPrompt) {
        Write-Host ''
        Write-InfoLine 'No console to ask, so I left everything alone.' 'Yellow'
        return
    }
    if ($accepted.Count -eq 0) {
        Write-Host ''
        Write-InfoLine 'Nothing changed. Run the tool again when you are ready.' 'Yellow'
        return
    }

    $apps = @(Get-AffectedApps -Targets $accepted)
    if ($apps.Count -gt 0) {
        $question = 'Some files are in use by {0}. Close it now? Save your work first.' -f ($apps -join ', ')
        if ((Get-Answer $question) -eq 'Y') { Close-AffectedApps -Names $apps }
    }

    Ensure-Quarantine

    $infection = @($accepted | Where-Object { (Get-FindingTier $_) -eq 'Fix' -and $_.Action -ne 'ClearClipboard' })
    if ($infection.Count -gt 0) {
        if ($script:IsAdmin) {
            Set-C2Firewall
        } else {
            Write-InfoLine 'No administrator rights, so the firewall block was skipped.' 'DarkGray'
        }
    }

    Write-Section 'Removing and repairing'

    foreach ($target in @(Get-OrderedTargets -Targets $accepted)) {
        $before = $script:Actions.Count
        Invoke-Finding -Finding $target | Out-Null
        for ($index = $before; $index -lt $script:Actions.Count; $index++) { Write-ActionLine $script:Actions[$index] }
    }

    # The implant made this folder. Once the files are out, an empty
    # %APPDATA%\Adobe\ARM is a leftover, not an Adobe installation.
    $fakeArm = Join-Path $env:APPDATA 'Adobe\ARM'
    if (Test-Path -LiteralPath $fakeArm) {
        $left = @(Get-ChildItem -LiteralPath $fakeArm -Force -ErrorAction SilentlyContinue)
        if ($left.Count -eq 0) {
            try {
                Remove-Item -LiteralPath $fakeArm -Force -ErrorAction Stop
                Write-Host ('   [REMOVED]  {0}' -f (Format-ShortPath $fakeArm)) -ForegroundColor Green
            } catch { }
        }
    }

    $verification = Invoke-CleanupVerification
    $script:Verification = $verification

    Write-Section 'Verifying the cleanup'
    if (-not $verification.Ran) {
        Write-InfoLine 'The verification pass could not finish.' 'Yellow'
        if ($verification.Error) { Write-Host ('   {0}' -f $verification.Error) -ForegroundColor DarkGray }
        Write-InfoLine 'Reboot, then run the tool again to double-check the machine.' 'Gray'
    } elseif ($verification.Clean) {
        if ($verification.High -gt 0) {
            Write-InfoLine ('Re-ran {0} removal checks: nothing else is left to remove, but {1} high finding(s) are still there. You kept them, or they have no safe automatic fix.' -f $verification.Checks, $verification.High) 'Yellow'
        } else {
            Write-InfoLine ('Re-ran {0} removal checks: nothing from this family remains.' -f $verification.Checks) 'Green'
        }
    } else {
        Write-InfoLine ('Re-ran {0} removal checks: {1} item(s) are still present.' -f $verification.Checks, $verification.Remaining.Count) 'Red'
        foreach ($item in $verification.Remaining) {
            Write-Host ('   [STILL PRESENT] {0}' -f $item.Title) -ForegroundColor Red
            Write-Host ('                    {0}' -f (Format-ShortPath $item.Target)) -ForegroundColor Gray
        }
        Write-InfoLine 'If a file was in use, reboot and run the tool again.' 'Gray'
    }

    Write-Manifest
    Write-QuarantineReadme
    Write-Report

    $handled = @($script:Actions | Where-Object { $script:DoneResults -contains $_.Result }).Count
    if ($handled -eq 0) {
        Write-Host ''
        Write-InfoLine 'Nothing could be handled. Reboot and run the tool again.' 'Yellow'
        return
    }

    $clearedClipboard = @($script:Actions | Where-Object { $_.Kind -eq 'Clipboard' }).Count -gt 0

    # Passwords are only at risk after an infection, not after a stray trace.
    if ($infection.Count -gt 0) { Write-NextSteps -Removed $handled }

    Write-Host ''
    Write-Host ('  Quarantine folder: {0}' -f $script:QuarantineDir) -ForegroundColor White
    Write-Host '  I am opening it now. Read README.txt, manifest.csv and report.html.' -ForegroundColor Gray
    try {
        Start-Process -FilePath 'explorer.exe' -ArgumentList ('"{0}"' -f $script:QuarantineDir) -ErrorAction Stop
    } catch { }

    Write-Host ''
    Read-Host '  Press Enter when you are done looking' | Out-Null

    $delete = Get-Answer 'Delete this quarantine folder for good? There is no undo.' 'N'
    if ($delete -eq 'Y') {
        try {
            Remove-QuarantineRun | Out-Null
            Write-Host ''
            Write-InfoLine 'Deleted. The files are gone.' 'Green'
        } catch {
            Write-InfoLine ('Could not delete the folder: ' + $_.Exception.Message) 'Red'
            Write-InfoLine ('You can delete it by hand: ' + $script:QuarantineDir) 'DarkGray'
        }
    } else {
        Write-Host ''
        Write-InfoLine ('Kept for inspection: ' + $script:QuarantineDir) 'Yellow'
        if ($clearedClipboard) {
            Write-InfoLine 'Next time you run the tool, it will offer to restore the backups. Clipboard copies are never put back.' 'DarkGray'
        } else {
            Write-InfoLine 'Next time you run the tool, it will offer to put everything back.' 'DarkGray'
        }
    }
}

#endregion

#region firewall

function Set-C2HostsBlock {
    param([string]$HostsPath = '')

    $result = [pscustomobject]@{ Changed = $false; Count = 0; Error = '' }

    if (-not $HostsPath) { $HostsPath = Join-Path $env:SystemRoot 'System32\drivers\etc\hosts' }
    if (-not (Test-Path -LiteralPath $HostsPath)) {
        $result.Error = 'hosts file not found'
        return $result
    }

    try {
        $original = [IO.File]::ReadAllText($HostsPath)
        $kept = New-Object System.Collections.Generic.List[string]
        $inBlock = $false

        # Keep every line the user or Windows put there. Only the marked
        # section owned by this tool is replaced, so running it twice is safe.
        foreach ($line in ($original -split "`r?`n")) {
            $trim = $line.Trim()
            if ($trim -eq $script:HostsBlockStart) { $inBlock = $true; continue }
            if ($trim -eq $script:HostsBlockEnd)   { $inBlock = $false; continue }
            if (-not $inBlock) { $kept.Add($line) }
        }
        while ($kept.Count -gt 0 -and $kept[$kept.Count - 1].Trim() -eq '') {
            $kept.RemoveAt($kept.Count - 1)
        }

        $lines = New-Object System.Collections.Generic.List[string]
        foreach ($line in $kept) { $lines.Add($line) }
        $lines.Add($script:HostsBlockStart)
        foreach ($domain in $script:KnownC2Domains) { $lines.Add('0.0.0.0 ' + $domain) }
        $lines.Add($script:HostsBlockEnd)

        $content = ($lines -join "`r`n") + "`r`n"
        if ($content -ne $original) {
            $utf8 = New-Object System.Text.UTF8Encoding($false)
            $temp  = $HostsPath + '.mbsr.tmp'
            [IO.File]::WriteAllText($temp, $content, $utf8)
            try {
                Move-Item -LiteralPath $temp -Destination $HostsPath -Force -ErrorAction Stop
            } catch {
                [IO.File]::Copy($temp, $HostsPath, $true)
                Remove-Item -LiteralPath $temp -Force -ErrorAction SilentlyContinue
            }
            $result.Changed = $true
        }
        $result.Count = $script:KnownC2Domains.Count
    } catch {
        $result.Error = $_.Exception.Message
    }

    return $result
}

function Set-C2Firewall {
    if (-not $script:IsAdmin) {
        Write-InfoLine 'Firewall and hosts changes need an elevated window. Skipped.' 'Yellow'
        return
    }

    foreach ($ip in $script:KnownC2) {
        $name = 'MrBeastScamRemover - C2 block ' + $ip
        if (Get-NetFirewallRule -DisplayName $name -ErrorAction SilentlyContinue) { continue }

        try {
            New-NetFirewallRule -DisplayName $name -Direction Outbound -Action Block -RemoteAddress $ip -Profile Any -ErrorAction Stop | Out-Null
            Write-InfoLine ('Blocked outbound traffic to ' + $ip) 'Green'
        } catch {
            Write-InfoLine ('Could not block ' + $ip + ': ' + $_.Exception.Message) 'Red'
        }
    }

    $hosts = Set-C2HostsBlock
    if ($hosts.Error) {
        Write-InfoLine ('Could not update the hosts file: ' + $hosts.Error) 'Red'
    } else {
        Write-InfoLine ('Blocked {0} known C2 domains in the hosts file' -f $hosts.Count) 'Green'
    }
}

#endregion

#region summary

function Write-Summary {
    $high   = @($script:Findings | Where-Object { $_.Severity -eq 'High' }).Count
    $medium = @($script:Findings | Where-Object { $_.Severity -eq 'Medium' }).Count
    $low    = @($script:Findings | Where-Object { $_.Severity -eq 'Low' }).Count
    $info   = @($script:Findings | Where-Object { $_.Severity -eq 'Info' }).Count
    $total  = $script:Findings.Count
    $activeHigh = @($script:Findings | Where-Object { $_.Severity -eq 'High' -and $_.Removable }).Count

    Write-Section 'Result'

    if ($total -eq 0) {
        Write-Host '   Nothing from this family is on the machine.' -ForegroundColor Green
        return
    }

    Write-Host ('   {0} finding(s): {1} high, {2} medium, {3} low, {4} info' -f $total, $high, $medium, $low, $info)
    Write-Host ''

    $clipboard   = @($script:Findings | Where-Object { $_.Rule -eq 'CLIPBOARD-LURE' }).Count
    $otherMedium = $medium - $clipboard

    if ($high -gt 0) {
        if ($activeHigh -gt 0) {
            Write-Host '   The high findings are the infection. Say yes below to remove and repair them, then reboot.' -ForegroundColor Red
            if ($high -gt $activeHigh) {
                Write-Host ('   {0} high finding(s) have no safe automatic fix. Read the note under each one.' -f ($high - $activeHigh)) -ForegroundColor Yellow
            }
        } else {
            Write-Host '   The high findings have no safe automatic fix. Read the note under each one.' -ForegroundColor Yellow
        }
        if ($clipboard -gt 0) {
            Write-Host '   A ClickFix-style command is on the clipboard. Do not paste it. Agree to clear it below.' -ForegroundColor Yellow
        }
    } else {
        if ($clipboard -gt 0) {
            Write-Host '   A ClickFix-style command is on the clipboard. Do not paste it. Agree to clear it below.' -ForegroundColor Yellow
        }
        if ($otherMedium -gt 0) {
            Write-Host '   Nothing conclusive. The medium findings could be yours, so I ask about each one.' -ForegroundColor Yellow
        } elseif ($low -gt 0) {
            Write-Host '   No active infection. The low findings are traces of execution.' -ForegroundColor Green
        } elseif ($clipboard -eq 0) {
            Write-Host '   No active infection. The notes above are context.' -ForegroundColor Green
        }
    }
}

function Write-NextSteps {
    param([int]$Removed)

    if ($Removed -le 0) { return }

    Write-Section 'After the cleanup'
    Write-Host '   1. Reboot.' -ForegroundColor White
    Write-Host '   2. Run the tool again. The high findings should be gone.' -ForegroundColor White
    Write-Host '   3. Change passwords from a different device: email first,' -ForegroundColor White
    Write-Host '      then Discord (password, 2FA, Devices, remove all sessions),' -ForegroundColor White
    Write-Host '      then Steam, Roblox, banking, exchanges and wallets.' -ForegroundColor White
    Write-Host ''
    Write-Host '   Removing the file does not log the attacker out. A password change' -ForegroundColor DarkGray
    Write-Host '   does not end an open session. Revoking the sessions is the step' -ForegroundColor DarkGray
    Write-Host '   that matters.' -ForegroundColor DarkGray
}

function New-ReportHtml {
    param($Report)

    $findings = [object[]]$Report.findings
    $actions  = [object[]]$Report.actions

    $high    = @($findings | Where-Object { $_.severity -eq 'High' }).Count
    $total   = $findings.Count
    $handled = @($actions | Where-Object { $script:DoneResults -contains $_.result }).Count
    $failed  = @($actions | Where-Object { $_.result -in @('failed', 'skipped') }).Count

    $version   = [string]$Report.version
    $runId     = [string]$Report.run_id
    $timestamp = [string]$Report.timestamp
    try {
        $timestamp = [datetime]::Parse(
            $timestamp,
            [Globalization.CultureInfo]::InvariantCulture,
            [Globalization.DateTimeStyles]::RoundtripKind
        ).ToString('yyyy-MM-dd HH:mm:ss')
    } catch { }

    $role = 'standard user'
    if ([bool]$Report.admin) { $role = 'administrator' }
    $machine = ([string]$Report.host) + '\' + ([string]$Report.user)

    $verdictClass = 'verdict'
    if ($failed -gt 0) { $verdictClass = 'verdict warn' }

    $verification = $null
    if ($Report -is [System.Collections.IDictionary]) {
        if ($Report.Contains('verification')) { $verification = $Report['verification'] }
    } elseif ($Report.PSObject.Properties['verification']) {
        $verification = $Report.verification
    }

    if ($total -eq 0) {
        $verdict = 'No findings were recorded for this run.'
    } elseif ($failed -gt 0) {
        $verdict = '{0} finding(s) were recorded, including {1} high-severity. {2} item(s) were handled and {3} did not complete. Reboot, then run the tool again for anything that failed.' -f $total, $high, $handled, $failed
    } elseif ($handled -gt 0) {
        $verdict = '{0} finding(s) were recorded, including {1} high-severity. {2} item(s) were handled: files quarantined, entries removed, changed files repaired, or a clipboard lure cleared. Nothing is permanently deleted until you answer the delete question.' -f $total, $high, $handled
    } else {
        $verdict = '{0} finding(s) were recorded, including {1} high-severity. No automatic action was completed.' -f $total, $high
    }

    $statFailedClass = 'stat'
    if ($failed -gt 0) { $statFailedClass = 'stat bad' }

    $css = @'
:root {
  color-scheme: light dark;
  --bg: #f2f5f7;
  --card: #ffffff;
  --text: #172026;
  --muted: #566571;
  --line: #d8e0e6;
  --brand: #0e5968;
  --high: #b42318;
  --high-bg: #fde7e4;
  --medium: #8a5200;
  --medium-bg: #fff0d2;
  --low: #655800;
  --low-bg: #fff7c8;
  --info: #215a86;
  --info-bg: #e1edf7;
  --ok: #17643a;
  --ok-bg: #e0f3e7;
  --review-bg: #ebf0f3;
}
@media (prefers-color-scheme: dark) {
  :root {
    --bg: #0d1317;
    --card: #151e24;
    --text: #e7eef2;
    --muted: #9db0bc;
    --line: #293843;
    --brand: #7bd3de;
    --high: #ff9d92;
    --high-bg: #431b18;
    --medium: #ffc76b;
    --medium-bg: #3d2c0c;
    --low: #f0df86;
    --low-bg: #35310f;
    --info: #9bcbf1;
    --info-bg: #163047;
    --ok: #8ed8a9;
    --ok-bg: #143622;
    --review-bg: #1d2a33;
  }
}
* { box-sizing: border-box; }
body { margin: 0; background: var(--bg); color: var(--text); font: 15px/1.55 -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Arial, sans-serif; }
.wrap { max-width: 920px; margin: 0 auto; padding: 26px 20px; }
header.top { background: #102a36; color: #f2f8fa; border-bottom: 4px solid #2c8c9e; }
header.top .wrap { padding-top: 20px; padding-bottom: 20px; }
.brand { margin: 0; font-size: 18px; font-weight: 700; }
.brand span { color: #b9d3dc; font-weight: 400; }
.sub { margin: 6px 0 0; color: #c6d8df; font-size: 13px; }
h1 { margin: 0 0 4px; font-size: 30px; line-height: 1.15; }
.lead { margin: 0 0 22px; color: var(--muted); font-size: 16px; }
.grid { display: grid; grid-template-columns: repeat(4, minmax(0, 1fr)); gap: 12px; margin: 0 0 20px; }
.stat { background: var(--card); border: 1px solid var(--line); border-radius: 10px; padding: 14px 16px; }
.stat .num { display: block; font-size: 28px; font-weight: 700; line-height: 1.1; }
.stat .label { display: block; margin-top: 4px; color: var(--muted); font-size: 11px; text-transform: uppercase; letter-spacing: .06em; }
.stat.high .num, .stat.bad .num { color: var(--high); }
.stat.ok .num { color: var(--ok); }
h2 { margin: 30px 0 10px; font-size: 20px; }
.verdict { background: var(--card); border: 1px solid var(--line); border-left: 5px solid var(--brand); border-radius: 8px; padding: 14px 16px; margin: 0; }
.verdict.warn { border-left-color: var(--high); }
.verdict p { margin: 0; }
.verdict .hint { margin-top: 8px; color: var(--muted); font-size: 13px; }
.panel { background: var(--card); border: 1px solid var(--line); border-radius: 10px; overflow: hidden; }
.scroll { overflow-x: auto; }
table { width: 100%; border-collapse: collapse; font-size: 13.5px; }
th, td { text-align: left; vertical-align: top; padding: 10px 12px; border-bottom: 1px solid var(--line); }
th { background: var(--review-bg); color: var(--muted); font-size: 11px; text-transform: uppercase; letter-spacing: .06em; }
tbody tr:last-child td { border-bottom: 0; }
code { font-family: Consolas, "Cascadia Mono", Menlo, monospace; font-size: 12.5px; }
.path { display: block; margin: 9px 0 0; padding: 8px 10px; background: var(--review-bg); border-radius: 6px; overflow-wrap: anywhere; word-break: break-word; }
.muted { color: var(--muted); font-size: 12.5px; }
.pill { display: inline-block; border-radius: 999px; padding: 2px 8px; font-size: 11px; font-weight: 700; letter-spacing: .04em; text-transform: uppercase; white-space: nowrap; }
.pill.high, .pill.bad { background: var(--high-bg); color: var(--high); }
.pill.medium { background: var(--medium-bg); color: var(--medium); }
.pill.low { background: var(--low-bg); color: var(--low); }
.pill.info, .pill.review { background: var(--info-bg); color: var(--info); }
.pill.ok { background: var(--ok-bg); color: var(--ok); }
.finding { background: var(--card); border: 1px solid var(--line); border-left: 5px solid var(--line); border-radius: 10px; padding: 14px 16px; margin: 0 0 12px; }
.finding.high { border-left-color: var(--high); }
.finding.medium { border-left-color: var(--medium); }
.finding.low { border-left-color: var(--low); }
.finding.info { border-left-color: var(--info); }
.finding-head { display: flex; flex-wrap: wrap; align-items: center; gap: 8px; }
.finding h3 { margin: 0; font-size: 16px; }
.finding .meta { margin: 8px 0 0; color: var(--muted); font-size: 12.5px; }
.finding .detail { margin: 9px 0 0; }
.finding .evidence { margin: 6px 0 0; color: var(--muted); font-size: 13px; }
.status { margin: 10px 0 0; font-size: 13px; font-weight: 600; }
.status.ok { color: var(--ok); }
.status.bad { color: var(--high); }
.status.review { color: var(--muted); }
.hash { margin: 8px 0 0; color: var(--muted); overflow-wrap: anywhere; word-break: break-word; }
.empty { margin: 0; padding: 14px 16px; color: var(--muted); }
.verify-box { padding: 14px 16px; }
.verify-box p { margin: 0; }
.about { background: var(--card); border: 1px solid var(--line); border-radius: 10px; padding: 14px 16px; color: var(--muted); font-size: 13px; }
.about p { margin: 0 0 8px; }
.about p:last-child { margin-bottom: 0; }
footer { margin-top: 28px; padding-top: 14px; border-top: 1px solid var(--line); color: var(--muted); font-size: 12px; }
@media (max-width: 640px) {
  .grid { grid-template-columns: repeat(2, minmax(0, 1fr)); }
  h1 { font-size: 24px; }
}
@media print {
  body { background: #fff; color: #000; }
  .wrap { max-width: none; padding: 0; }
  header.top { background: #fff; color: #000; border-bottom: 2px solid #000; }
  .brand span, .sub { color: #333; }
  .stat, .verdict, .finding, .panel { break-inside: avoid; }
}
'@

    $html = New-Object System.Text.StringBuilder
    [void]$html.AppendLine('<!DOCTYPE html>')
    [void]$html.AppendLine('<html lang="en">')
    [void]$html.AppendLine('<head>')
    [void]$html.AppendLine('<meta charset="utf-8">')
    [void]$html.AppendLine('<meta name="viewport" content="width=device-width, initial-scale=1">')
    [void]$html.AppendLine('<meta name="robots" content="noindex, nofollow">')
    [void]$html.AppendLine('<meta http-equiv="Content-Security-Policy" content="default-src ''none''; style-src ''unsafe-inline''">')
    [void]$html.AppendLine('<title>MrBeast Discord Scam Remover report</title>')
    [void]$html.AppendLine('<style>')
    [void]$html.AppendLine($css)
    [void]$html.AppendLine('</style>')
    [void]$html.AppendLine('</head>')
    [void]$html.AppendLine('<body>')
    [void]$html.AppendLine('<header class="top">')
    [void]$html.AppendLine('  <div class="wrap">')
    [void]$html.AppendLine('    <p class="brand">MrBeast Discord Scam Remover <span>by Pace1337</span></p>')
    [void]$html.AppendLine('    <p class="sub">Version ' + (ConvertTo-HtmlText $version) + ' &middot; run ' + (ConvertTo-HtmlText $runId) + '</p>')
    [void]$html.AppendLine('  </div>')
    [void]$html.AppendLine('</header>')
    [void]$html.AppendLine('<main class="wrap">')
    [void]$html.AppendLine('  <h1>Quarantine report</h1>')
    [void]$html.AppendLine('  <p class="lead">' + (ConvertTo-HtmlText $timestamp) + ' &middot; ' + (ConvertTo-HtmlText $machine) + ' &middot; ' + $role + '</p>')
    [void]$html.AppendLine('')
    [void]$html.AppendLine('  <section class="grid" aria-label="Summary">')
    [void]$html.AppendLine('    <div class="stat"><span class="num">' + $total + '</span><span class="label">Findings</span></div>')
    [void]$html.AppendLine('    <div class="stat high"><span class="num">' + $high + '</span><span class="label">High severity</span></div>')
    [void]$html.AppendLine('    <div class="stat ok"><span class="num">' + $handled + '</span><span class="label">Handled</span></div>')
    [void]$html.AppendLine('    <div class="' + $statFailedClass + '"><span class="num">' + $failed + '</span><span class="label">Failed</span></div>')
    [void]$html.AppendLine('  </section>')
    [void]$html.AppendLine('')
    [void]$html.AppendLine('  <div class="' + $verdictClass + '">')
    [void]$html.AppendLine('    <p>' + (ConvertTo-HtmlText $verdict) + '</p>')
    [void]$html.AppendLine('    <p class="hint">Nothing in this report is deleted automatically. The cleanup prompt decides whether the quarantine folder stays or goes.</p>')
    [void]$html.AppendLine('  </div>')
    [void]$html.AppendLine('')

    if ($verification) {
        $vRan       = [bool]$verification.ran
        $vClean     = [bool]$verification.clean
        $vChecks    = [int]$verification.checks
        $vHigh      = [int]$verification.high_remaining
        $vError     = [string]$verification.error
        $vRemaining = [object[]]$verification.remaining
        $vCount     = 0
        if ($vRemaining) { $vCount = $vRemaining.Count }

        [void]$html.AppendLine('  <h2>Cleanup verification</h2>')
        [void]$html.AppendLine('  <div class="panel">')
        [void]$html.AppendLine('    <div class="verify-box">')
        if (-not $vRan) {
            $verifyMessage = 'The verification pass could not finish'
            if ($vError) { $verifyMessage += ': ' + $vError }
            $verifyMessage += '. Reboot, then run the tool again to double-check the machine.'
            [void]$html.AppendLine('      <p><span class="pill bad">Not verified</span> ' + (ConvertTo-HtmlText $verifyMessage) + '</p>')
        } elseif ($vClean) {
            if ($vHigh -gt 0) {
                $verifyMessage = 'Re-checked {0} removal checks after quarantine. Nothing else is left to remove, but {1} high-severity finding(s) are still there: you kept them, or they have no safe automatic fix.' -f $vChecks, $vHigh
                [void]$html.AppendLine('      <p><span class="pill ok">Cleanup complete</span> ' + (ConvertTo-HtmlText $verifyMessage) + '</p>')
            } else {
                $verifyMessage = 'Re-checked {0} removal checks after quarantine. No high-severity finding remains.' -f $vChecks
                [void]$html.AppendLine('      <p><span class="pill ok">Verified clean</span> ' + (ConvertTo-HtmlText $verifyMessage) + '</p>')
            }
        } else {
            $verifyMessage = 'Re-checked {0} removal checks. {1} item(s) can still be removed. Reboot, then run the tool again.' -f $vChecks, $vCount
            [void]$html.AppendLine('      <p><span class="pill bad">Still present</span> ' + (ConvertTo-HtmlText $verifyMessage) + '</p>')
        }
        [void]$html.AppendLine('    </div>')

        if ($vRan -and (-not $vClean) -and $vCount -gt 0) {
            [void]$html.AppendLine('    <div class="scroll">')
            [void]$html.AppendLine('      <table>')
            [void]$html.AppendLine('        <thead><tr><th>Finding</th><th>Location</th><th>Rule</th></tr></thead>')
            [void]$html.AppendLine('        <tbody>')
            foreach ($item in $vRemaining) {
                $itemTitle = ConvertTo-HtmlText ([string]$item.title)
                $itemDetail = [string]$item.detail
                if ($itemDetail) {
                    $itemTitle = $itemTitle + '<br><span class="muted">' + (ConvertTo-HtmlText $itemDetail) + '</span>'
                }
                [void]$html.AppendLine('          <tr>')
                [void]$html.AppendLine('            <td>' + $itemTitle + '</td>')
                [void]$html.AppendLine('            <td><code>' + (ConvertTo-HtmlText ([string]$item.target)) + '</code></td>')
                [void]$html.AppendLine('            <td>' + (ConvertTo-HtmlText ([string]$item.rule)) + '</td>')
                [void]$html.AppendLine('          </tr>')
            }
            [void]$html.AppendLine('        </tbody>')
            [void]$html.AppendLine('      </table>')
            [void]$html.AppendLine('    </div>')
        }
        [void]$html.AppendLine('  </div>')
        [void]$html.AppendLine('')
    }

    [void]$html.AppendLine('  <h2>What was removed or repaired</h2>')

    if ($actions.Count -eq 0) {
        [void]$html.AppendLine('  <div class="panel"><p class="empty">No automatic actions were recorded.</p></div>')
    } else {
        [void]$html.AppendLine('  <div class="panel"><div class="scroll">')
        [void]$html.AppendLine('    <table>')
        [void]$html.AppendLine('      <thead><tr><th>Result</th><th>Kind</th><th>Original location</th><th>Backup and notes</th></tr></thead>')
        [void]$html.AppendLine('      <tbody>')
        foreach ($action in $actions) {
            $actionResult = [string]$action.result
            $actionClass = 'review'
            if ($script:DoneResults -contains $actionResult) { $actionClass = 'ok' }
            if ($actionResult -in @('failed', 'skipped')) { $actionClass = 'bad' }

            $kindText = ConvertTo-HtmlText ([string]$action.kind)
            $ruleText = ConvertTo-HtmlText ([string]$action.rule)
            $backupPath = [string]$action.backup
            $noteText = ConvertTo-HtmlText ([string]$action.note)
            $backupCell = '<span class="muted">No backup file.</span>'
            if ($backupPath) {
                $backupCell = '<code>' + (ConvertTo-HtmlText ([IO.Path]::GetFileName($backupPath))) + '</code>'
            }
            if ($noteText) { $backupCell = $backupCell + '<br><span class="muted">' + $noteText + '</span>' }

            [void]$html.AppendLine('        <tr>')
            [void]$html.AppendLine('          <td><span class="pill ' + $actionClass + '">' + (ConvertTo-HtmlText $actionResult) + '</span></td>')
            [void]$html.AppendLine('          <td>' + $kindText + '<br><span class="muted">' + $ruleText + '</span></td>')
            [void]$html.AppendLine('          <td><code>' + (ConvertTo-HtmlText ([string]$action.original)) + '</code></td>')
            [void]$html.AppendLine('          <td>' + $backupCell + '</td>')
            [void]$html.AppendLine('        </tr>')
        }
        [void]$html.AppendLine('      </tbody>')
        [void]$html.AppendLine('    </table>')
        [void]$html.AppendLine('  </div></div>')
    }

    [void]$html.AppendLine('')
    [void]$html.AppendLine('  <h2>Findings</h2>')

    if ($total -eq 0) {
        [void]$html.AppendLine('  <div class="panel"><p class="empty">No findings were recorded.</p></div>')
    } else {
        foreach ($finding in $findings) {
            $severity = [string]$finding.severity
            $category = [string]$finding.category
            $rule     = [string]$finding.rule
            $target   = [string]$finding.target
            $detail   = [string]$finding.detail
            $evidence = [string]$finding.evidence
            $sha      = [string]$finding['sha256']

            $sevClass = 'info'
            if ($severity -eq 'High')   { $sevClass = 'high' }
            if ($severity -eq 'Medium') { $sevClass = 'medium' }
            if ($severity -eq 'Low')    { $sevClass = 'low' }

            $statusText  = 'Information, left in place.'
            $statusClass = 'review'
            if ($category -eq 'Trace') {
                $statusText = 'Execution evidence, left in place.'
            }
            if ([bool]$finding.removable) {
                $statusText  = 'No action recorded.'
                $statusClass = 'bad'
                if ($finding['declined']) { $statusText = 'Left in place, as you asked.'; $statusClass = 'review' }
                foreach ($action in $actions) {
                    if ([string]$action.rule -eq $rule -and @([string]$action.original, [string]$action['finding']) -contains $target) {
                        $actionResult = [string]$action.result
                        $actionNote   = [string]$action.note
                        switch ($actionResult) {
                            'quarantined'  { $statusText = 'Moved to quarantine.'; $statusClass = 'ok' }
                            'removed'      { $statusText = 'Removed, with a backup kept in this folder.'; $statusClass = 'ok' }
                            'unregistered' { $statusText = 'Unregistered, with an XML backup kept in this folder.'; $statusClass = 'ok' }
                            'cleared'      { $statusText = 'Clipboard cleared, with a copy of the lure kept in this folder.'; $statusClass = 'ok' }
                            'repaired'     { $statusText = 'Repaired, with the original kept in this folder.'; $statusClass = 'ok' }
                            'stopped'      { $statusText = 'Process stopped.'; $statusClass = 'ok' }
                            'disabled'     { $statusText = 'Service stopped and disabled.'; $statusClass = 'ok' }
                            'enabled'      { $statusText = 'Turned back on.'; $statusClass = 'ok' }
                            'covered'      { $statusText = 'Already resolved together with another item.'; $statusClass = 'ok' }
                            'failed'       { $statusText = 'Could not be handled.'; $statusClass = 'bad' }
                            'skipped'      { $statusText = 'Not automated.'; $statusClass = 'bad' }
                            default        { $statusText = 'Result: ' + $actionResult; $statusClass = 'review' }
                        }
                        if ($actionResult -eq 'cleared' -and [string]$action.kind -eq 'Dns') { $statusText = 'DNS cache cleared.' }
                        if ($actionNote -and ($actionResult -eq 'failed' -or $actionResult -eq 'skipped')) {
                            $statusText = $statusText + ' ' + $actionNote
                        }
                        break
                    }
                }
            }

            $metaHtml = @()
            if ($rule)     { $metaHtml += (ConvertTo-HtmlText $rule) }
            if ($category) { $metaHtml += (ConvertTo-HtmlText $category) }

            [void]$html.AppendLine('  <article class="finding ' + $sevClass + '">')
            [void]$html.AppendLine('    <div class="finding-head">')
            [void]$html.AppendLine('      <span class="pill ' + $sevClass + '">' + (ConvertTo-HtmlText $severity) + '</span>')
            [void]$html.AppendLine('      <h3>' + (ConvertTo-HtmlText ([string]$finding.title)) + '</h3>')
            [void]$html.AppendLine('    </div>')
            if ($metaHtml.Count -gt 0) {
                [void]$html.AppendLine('    <p class="meta">' + ($metaHtml -join ' &middot; ') + '</p>')
            }
            if ($target) {
                [void]$html.AppendLine('    <code class="path">' + (ConvertTo-HtmlText $target) + '</code>')
            }
            if ($detail) {
                [void]$html.AppendLine('    <p class="detail">' + (ConvertTo-HtmlText $detail) + '</p>')
            }
            if ($evidence) {
                [void]$html.AppendLine('    <p class="evidence">Evidence: ' + (ConvertTo-HtmlText $evidence) + '</p>')
            }
            if ($sha) {
                [void]$html.AppendLine('    <p class="hash"><strong>SHA-256:</strong> ' + (ConvertTo-HtmlText $sha) + '</p>')
            }
            [void]$html.AppendLine('    <p class="status ' + $statusClass + '">' + (ConvertTo-HtmlText $statusText) + '</p>')
            [void]$html.AppendLine('  </article>')
        }
    }

    [void]$html.AppendLine('')
    [void]$html.AppendLine('  <h2>About this report</h2>')
    [void]$html.AppendLine('  <div class="about">')
    [void]$html.AppendLine('    <p>Generated locally by MrBeast Discord Scam Remover ' + (ConvertTo-HtmlText $version) + ' by Pace1337. Nothing was uploaded. This page makes no network requests and runs no scripts.</p>')
    [void]$html.AppendLine('    <p>It sits next to <code>manifest.csv</code>, <code>README.txt</code> and <code>report.json</code>. <code>report.json</code> carries the same data for scripts.</p>')
    [void]$html.AppendLine('    <p>To undo the cleanup, run the tool again and answer yes to "Put everything back before scanning?". Files ending in <code>.quarantine</code> cannot run from that folder.</p>')
    [void]$html.AppendLine('  </div>')
    [void]$html.AppendLine('')
    [void]$html.AppendLine('  <footer>MrBeast Discord Scam Remover ' + (ConvertTo-HtmlText $version) + ' &middot; MIT license &middot; Pace1337</footer>')
    [void]$html.AppendLine('</main>')
    [void]$html.AppendLine('</body>')
    [void]$html.AppendLine('</html>')

    return $html.ToString()
}

function Write-Report {
    if ($script:Actions.Count -eq 0) { return }

    Ensure-Quarantine
    $jsonPath = Join-Path $script:QuarantineDir 'report.json'
    $htmlPath = Join-Path $script:QuarantineDir 'report.html'

    # Built explicitly: Select-Object on a generic list throws a type error in
    # Windows PowerShell 5.1 once the objects carry a hashtable property.
    $findingRows = New-Object System.Collections.Generic.List[object]
    foreach ($finding in $script:Findings) {
        $row = [ordered]@{}
        $row['rule']      = [string]$finding.Rule
        $row['severity']  = [string]$finding.Severity
        $row['category']  = [string]$finding.Category
        $row['title']     = [string]$finding.Title
        $row['target']    = [string]$finding.Target
        $row['detail']    = [string]$finding.Detail
        $row['evidence']  = [string]$finding.Evidence
        $row['sha256']    = [string]$finding.Sha256
        $row['removable'] = [bool]$finding.Removable
        $row['action']    = [string]$finding.Action
        $row['tier']      = Get-FindingTier $finding
        $row['declined']  = $script:Declined.ContainsKey((Get-FindingKey $finding.Rule $finding.Target))
        $findingRows.Add($row)
    }

    $actionRows = New-Object System.Collections.Generic.List[object]
    foreach ($action in $script:Actions) {
        $row = [ordered]@{}
        $row['time']     = [string]$action.Time
        $row['rule']     = [string]$action.Rule
        $row['severity'] = [string]$action.Severity
        $row['kind']     = [string]$action.Kind
        $row['original'] = [string]$action.Original
        $row['backup']   = [string]$action.Backup
        $row['sha256']   = [string]$action.Sha256
        $row['result']   = [string]$action.Result
        $row['note']     = [string]$action.Note
        $row['finding']  = [string]$action.Finding
        $actionRows.Add($row)
    }

    $report = [ordered]@{}
    $report['tool']      = 'MrBeastScamRemover'
    $report['version']   = $script:Version
    $report['run_id']    = $script:RunId
    $report['timestamp'] = (Get-Date).ToString('o')
    $report['host']      = $env:COMPUTERNAME
    $report['user']      = $env:USERNAME
    $report['admin']     = $script:IsAdmin

    if ($script:Verification) {
        $verification = $script:Verification
        $remainingRows = New-Object System.Collections.Generic.List[object]
        foreach ($item in $verification.Remaining) {
            $row = [ordered]@{}
            $row['rule']         = [string]$item.Rule
            $row['severity']     = [string]$item.Severity
            $row['title']        = [string]$item.Title
            $row['target']       = [string]$item.Target
            $row['detail']       = [string]$item.Detail
            $row['action_label'] = [string]$item.ActionLabel
            $remainingRows.Add($row)
        }

        $verificationRow = [ordered]@{}
        $verificationRow['ran']            = [bool]$verification.Ran
        $verificationRow['checks']         = [int]$verification.Checks
        $verificationRow['clean']          = [bool]$verification.Clean
        $verificationRow['high_remaining'] = [int]$verification.High
        $verificationRow['checked_at']     = [string]$verification.CheckedAt
        $verificationRow['error']          = [string]$verification.Error
        $verificationRow['remaining']      = $remainingRows
        $report['verification'] = $verificationRow
    }

    $report['findings']  = $findingRows
    $report['actions']   = $actionRows

    Write-Host ''
    $encoding = New-Object Text.UTF8Encoding($false)

    try {
        $json = ConvertTo-Json -InputObject $report -Depth 6
        [IO.File]::WriteAllText($jsonPath, $json, $encoding)
        Write-InfoLine ('Data:   ' + $jsonPath)
    } catch {
        Write-InfoLine ('Could not write report.json: ' + $_.Exception.Message) 'Red'
    }

    try {
        $markup = New-ReportHtml -Report $report
        [IO.File]::WriteAllText($htmlPath, $markup, $encoding)
        Write-InfoLine ('Report: ' + $htmlPath) 'Green'
    } catch {
        Write-InfoLine ('Could not write report.html: ' + $_.Exception.Message) 'Red'
    }
}

#endregion

#region main

function Invoke-Main {
    if (-not $script:IsAdmin -and $script:CanPrompt) {
        Write-Host ''
        Write-Host '  Asking Windows for administrator rights...' -ForegroundColor Gray
        $arguments = '-NoProfile -ExecutionPolicy Bypass -File "{0}"' -f $PSCommandPath
        try {
            Start-Process -FilePath 'powershell.exe' -Verb RunAs -ArgumentList $arguments -WorkingDirectory (Split-Path -Parent $PSCommandPath) -ErrorAction Stop
            exit 0
        } catch {
            Write-Host '  No admin rights. I will skip the checks that need them.' -ForegroundColor Yellow
        }
    }

    Write-Banner

    if ($script:CanPrompt) {
        $manifest = Get-NewestQuarantineManifest
        if ($manifest) {
            Write-Section 'Quarantine from an earlier run'
            Write-Host ('  {0}' -f $manifest.Directory.FullName) -ForegroundColor Gray
            Write-Host ('  Created {0}.' -f $manifest.LastWriteTime.ToString('yyyy-MM-dd HH:mm')) -ForegroundColor Gray
            $restore = Get-Answer 'Put everything back before scanning?' 'N'
            if ($restore -eq 'Y') {
                Invoke-Restore -ManifestPath $manifest.FullName
                Write-Host ''
                Read-Host 'Press Enter to close' | Out-Null
                exit 0
            }
        }
    }

    Write-Host ''
    Write-Host '  Scanning. Nothing changes until you answer the questions at the end.' -ForegroundColor Gray
    Write-Host ''

    $script:Verification = $null
    Test-LoaderFiles
    Test-LauncherFiles
    Test-PayloadFiles
    Test-DiscordClient
    Test-EditorExtensions
    Test-AiAgentAbuse
    Test-KongTuke
    Test-FakeCheat
    Test-TerminalFix
    Test-SideloadStaging
    Test-FamilySignatures
    Test-JavaSideload
    Test-MaliciousProcesses
    Test-StartupFolders
    Test-RunKeys
    Test-ScheduledTasks
    Test-Services
    Test-WmiPersistence
    Test-ComHijacks
    Test-SystemTampering
    Test-SecuritySettings
    Test-LogonHooks
    Test-BrowserArtifacts
    Test-BrowserHijack
    Test-SourceInfection
    Test-RunMru
    Test-PowerShellHistory
    Test-PowerShellScriptBlocks
    Test-ClipboardLure
    Test-ExecutionTraces
    Test-Network
    Test-SecurityPosture
    Test-DeepSweep

    Write-Summary

    $active = @($script:Findings | Where-Object { $_.Removable })
    $traces = @($script:Findings | Where-Object { $_.Rule -eq 'PREFETCH' })

    if ($active.Count -gt 0) {
        Invoke-Quarantine
    } elseif ($script:Findings.Count -gt 0) {
        Write-Section 'What happens next'
        if ($traces.Count -gt 0) {
            Write-Host '   The only file findings are execution traces. I leave those alone.' -ForegroundColor Gray
            Write-Host '   They are evidence that the payload ran, not an active infection.' -ForegroundColor Gray
        } elseif (@($script:Findings | Where-Object { $_.Severity -in @('High', 'Medium') }).Count -eq 0) {
            Write-Host '   The notes above are context, not an infection. Nothing to do.' -ForegroundColor Green
        } else {
            Write-Host '   Nothing here has a safe automatic fix. Read the note under each finding.' -ForegroundColor Yellow
        }
    }

    Write-Host ''
    if ($script:CanPrompt) {
        Read-Host 'Press Enter to close' | Out-Null
    }
    exit 0
}

# The engine is safe to dot-source for tests. Running the file starts the
# guided flow; importing it does not.
if ($MyInvocation.InvocationName -ne '.') {
    Invoke-Main
}

#endregion

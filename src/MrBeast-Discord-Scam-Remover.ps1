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
anything is still there.

Scope: the malware behind the MrBeast giveaway spam on Discord. That is the
S836 and AdobeARM chain, a changed Discord client, the Luckyware giveaway
kit, the Geaix fake AI extension, the fake Ren'Py games, the programs that
stay on the PC after the theft, and the places where they start again.
Campaigns with no known link to that scam do not belong here. Stealers that
rewrite the Discord client are in scope, because that is how a hijacked
account keeps sending the spam.

Version 4.2.0. MIT. Built by Pace1337.
#>

$ErrorActionPreference = 'Continue'
$ProgressPreference    = 'SilentlyContinue'

$script:Version = '4.2.0'
$script:RunId   = Get-Date -Format 'yyyyMMdd-HHmmss'

$script:IsAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
    [Security.Principal.WindowsBuiltInRole]::Administrator)

#region whose account

# A child or a colleague often has no administrator rights. Windows then asks
# for the password of somebody who has, and the tool runs as that person. Their
# account is clean. The one with the malware belongs to whoever is signed in.
function Get-DesktopOwner {
    try {
        $session = (Get-Process -Id $PID).SessionId
        # The desktop is the oldest one. Later ones are only folder windows.
        foreach ($shell in @(Get-CimInstance -ClassName Win32_Process -Filter "Name='explorer.exe'" -ErrorAction Stop | Sort-Object CreationDate)) {
            if ([int]$shell.SessionId -ne $session) { continue }
            $owner = Invoke-CimMethod -InputObject $shell -MethodName GetOwnerSid -ErrorAction Stop
            if ($owner.Sid) { return [string]$owner.Sid }
        }
    } catch { }
    return ''
}

function Enter-Account {
    param([string]$Sid)

    # Points HKCU: and the profile folders at another account that is signed in.
    if ($Sid -notmatch '^S-1-(5-21|12-1)-[\d-]+$' -or -not (Test-Path -LiteralPath "Registry::HKEY_USERS\$Sid\Software")) { return $false }
    $list = Get-ItemProperty -LiteralPath "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\$Sid" -ErrorAction SilentlyContinue
    $homeFolder = [string]$list.ProfileImagePath
    if (-not $homeFolder -or -not (Test-Path -LiteralPath $homeFolder -PathType Container)) { return $false }
    try {
        Remove-PSDrive -Name HKCU -Force -ErrorAction Stop
        New-PSDrive -Name HKCU -PSProvider Registry -Root "HKEY_USERS\$Sid" -Scope Global -ErrorAction Stop | Out-Null
    } catch { return $false }

    $places = Get-Item -LiteralPath 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\Shell Folders' -ErrorAction SilentlyContinue
    $script:AccountFolders = @{}
    foreach ($pair in @(@('Desktop', 'Desktop', 'Desktop'), @('MyDocuments', 'Personal', 'Documents'), @('MyPictures', 'My Pictures', 'Pictures'),
            @('MyMusic', 'My Music', 'Music'), @('MyVideos', 'My Video', 'Videos'), @('Favorites', 'Favorites', 'Favorites'),
            @('ApplicationData', 'AppData', 'AppData\Roaming'), @('LocalApplicationData', 'Local AppData', 'AppData\Local'),
            @('StartMenu', 'Start Menu', 'AppData\Roaming\Microsoft\Windows\Start Menu'),
            @('Programs', 'Programs', 'AppData\Roaming\Microsoft\Windows\Start Menu\Programs'),
            @('Startup', 'Startup', 'AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup'),
            @('SendTo', 'SendTo', 'AppData\Roaming\Microsoft\Windows\SendTo'))) {
        $path = ''
        if ($places) { $path = [string]$places.GetValue($pair[1]) }
        if (-not $path -or -not (Test-Path -LiteralPath $path)) { $path = Join-Path $homeFolder $pair[2] }
        $script:AccountFolders[$pair[0]] = $path
    }
    $env:USERPROFILE  = $homeFolder
    $env:APPDATA      = $script:AccountFolders.ApplicationData
    $env:LOCALAPPDATA = $script:AccountFolders.LocalApplicationData
    $env:TEMP         = Join-Path $env:LOCALAPPDATA 'Temp'
    $env:TMP          = $env:TEMP
    $name = Split-Path -Leaf $homeFolder
    try { $name = ([Security.Principal.SecurityIdentifier]$Sid).Translate([Security.Principal.NTAccount]).Value.Split('\')[-1] } catch { }
    $env:USERNAME = $name
    $script:AccountSid = $Sid
    # The window does its work in a second runspace, which starts from here too.
    [AppDomain]::CurrentDomain.SetData('MrBeastScamRemover.Account', $Sid)
    return $true
}

function Get-UserFolder {
    param([string]$Name)
    if ($script:AccountFolders -and $script:AccountFolders.ContainsKey($Name)) { return [string]$script:AccountFolders[$Name] }
    return [Environment]::GetFolderPath($Name)
}

function Get-UserHive {
    if ($script:AccountSid) { return ('HKEY_USERS\' + $script:AccountSid) }
    return 'HKEY_CURRENT_USER'
}

$script:AccountSid = ''
$script:AccountFolders = $null
$otherAccount = [string][AppDomain]::CurrentDomain.GetData('MrBeastScamRemover.Account')
if (-not $otherAccount -and $script:IsAdmin -and $MyInvocation.InvocationName -ne '.') {
    $otherAccount = Get-DesktopOwner
    if ($otherAccount -eq [Security.Principal.WindowsIdentity]::GetCurrent().User.Value) { $otherAccount = '' }
}
if ($otherAccount) { [void](Enter-Account $otherAccount) }

#endregion

$script:QuarantineRoot = Join-Path $env:USERPROFILE 'MrBeastScam_Quarantine'
$script:QuarantineDir  = Join-Path $script:QuarantineRoot $script:RunId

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
$script:RecoveryPath = ''
$script:RestoreResult = $null
$script:LogoSvg = '<svg class="logo" viewBox="0 0 100 100" aria-hidden="true"><rect x="16" y="16" width="68" height="68" rx="11" transform="rotate(45 50 50)" fill="#16130B"/><g transform="translate(50 51) scale(1.06) translate(-50 -51)"><path fill="none" stroke="#FFD400" stroke-width="5.4" stroke-linecap="round" stroke-linejoin="round" d="M50,37 C44,24 33,22 33,29.5 C33,35 41,37 50,37 C59,37 67,35 67,29.5 C67,22 56,24 50,37"/><path fill="#FFD400" d="M29,37 H71 A2.5,2.5 0 0 1 73.5,39.5 V46 A2.5,2.5 0 0 1 71,48.5 H56.2 L56.8,37 H43.2 L43.8,48.5 H29 A2.5,2.5 0 0 1 26.5,46 V39.5 A2.5,2.5 0 0 1 29,37 Z M30,51.5 H44 L44.6,62 A5.4,4.4 0 0 0 55.4,62 L56,51.5 H70 V73.5 A3,3 0 0 1 67,76.5 H33 A3,3 0 0 1 30,73.5 Z M50,68 A3.9,3.9 0 0 0 50,75.8 A3.9,3.9 0 0 0 50,68 Z" fill-rule="evenodd"/></g></svg>'
$script:EnginePath = $PSCommandPath

# Set only while the window is open. $script:App belongs to the window side,
# $script:Ui is shared with the runspace that does the work.
$script:Ui  = $null
$script:App = $null

# Every check of a scan, in order: the function, the area the window shows it
# under, and its usual share of the time. The slow sweep comes near the end.
# Only the question how it got in waits for everything the others found.
$script:ScanSteps = @(
    @('Test-LoaderFiles', 'Files', 2),
    @('Test-LauncherFiles', 'Files', 2),
    @('Test-PayloadFiles', 'Files', 10),
    @('Test-GameLoader', 'Files', 3),
    @('Test-AfterTheft', 'Files', 2),
    @('Test-StolenData', 'Files', 1),
    @('Test-DiscordClient', 'Discord', 3),
    @('Test-WalletApps', 'Wallets', 1),
    @('Test-EditorExtensions', 'Programs', 1),
    @('Test-FamilySignatures', 'Programs', 12),
    @('Test-JavaSideload', 'Programs', 1),
    @('Test-MaliciousProcesses', 'Programs', 1),
    @('Test-SourceInfection', 'Programs', 5),
    @('Test-StartupFolders', 'Autostart', 1),
    @('Test-RunKeys', 'Autostart', 1),
    @('Test-ScheduledTasks', 'Autostart', 1),
    @('Test-Services', 'Autostart', 1),
    @('Test-WmiPersistence', 'Autostart', 1),
    @('Test-ComHijacks', 'Autostart', 3),
    @('Test-LogonHooks', 'Autostart', 1),
    @('Test-SystemTampering', 'Windows', 1),
    @('Test-SecuritySettings', 'Windows', 1),
    @('Test-SecurityPosture', 'Windows', 1),
    @('Test-BrowserArtifacts', 'Browsers', 1),
    @('Test-BrowserHijack', 'Browsers', 1),
    @('Test-RunMru', 'Traces', 1),
    @('Test-PowerShellHistory', 'Traces', 1),
    @('Test-PowerShellScriptBlocks', 'Traces', 2),
    @('Test-ClipboardLure', 'Traces', 1),
    @('Test-ExecutionTraces', 'Traces', 1),
    @('Test-Network', 'Traces', 1),
    @('Test-DefenderHistory', 'Traces', 1),
    @('Test-DeepSweep', 'Files', 85),
    @('Test-Origin', 'Traces', 1)
)

# The post-quarantine verification pass runs the removal checks with console
# output muted and keeps its own finding list, so the report and the original
# findings are untouched.
$script:SilentScan  = $false
$script:Verification = $null
$script:VerificationChecks = @(
    'Test-LoaderFiles',
    'Test-LauncherFiles',
    'Test-PayloadFiles',
    'Test-GameLoader',
    'Test-AfterTheft',
    'Test-DiscordClient',
    'Test-StolenData',
    'Test-WalletApps',
    'Test-EditorExtensions',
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

    # Stealers that inject the Discord client: Unit 42, JFrog, badrulmunir.com.
    '307D9CEFA7A3147EB78C69EDED273E47C08DF44C2004F839548963268D19DD87' = 'VVS Stealer'
    '7A1554383345F31F3482BA3729C1126AF7C1D9376ABB07AD3EE189660C166A2B' = 'VVS Stealer'
    'C7E6591E5E021DAA30F949A6F6E0699EF2935D2D7C06EA006E3B201C52666E07' = 'VVS Stealer'
    '1209F141BAE435F4A8EC0CC0D79360AE55EA01B6BA736FCD8AF6AB35823AE6D2' = 'NyxStealer downloader'
    '148AA39667EB2359601CCEABDD4CEE6C4C85B2F1BF28D0BD4CE92E4174EADE9F' = 'NyxStealer'
    '8B18F0218C28317B5870505B3A27D64536ED8E508A440638D56EAC6600740432' = 'Cipher stealer (fake Solara)'

    # AmcaStealer (ThreatMon), Powercat (ThreatLocker), Skuld (Check Point),
    # SILENT (Breakglass), changed Exodus archive (SANS ISC).
    '6474498073D57DCA2FB1C43AA11A30B9299AB0B6197087EC820B7743EFA35FD8' = 'AmcaStealer'
    '43D211C6E217AE423E6084B2D7AD814717126058A21695BFD80EF55CCBFDEC7D' = 'AmcaStealer'
    'D1F9544E9B74152083F260E0A1572D9BE94C7F92F5E52AE68C373D0307DFA3EC' = 'AmcaStealer (unoplay.exe)'
    'DBE61F46BEF0A4C5DB5276F5822FA68E235E37BB6ED2CCC530EB0C4E9705C153' = 'AmcaStealer'
    'DF0F611867B3F673C80E673CE22F7512867B59CE5E7CA1807D8A5C6943984F18' = 'AmcaStealer (WindowsSystemService.exe)'
    'FA41E9479A82742CBCB8A43C94F86384C74EEC54EDAF417EE5E1EAF629B4F506' = 'AmcaStealer (abe_hook.dll)'
    'A9B4823A1B2C0702A1EB8A1BF18DB2D9C9604D2D2DD98A99F1D388BF7CFA71E3' = 'Powercat stealer'
    'A33A96CBD92EEF15116C0C1DCAA8FEB6EEE28A818046AC9576054183E920EEB5' = 'Powercat loader (jd-gui.jar)'
    'C0C3A0331B57D10D23A172A79BDF13AB066255DE41774E5A19DD8A8E8446E1FA' = 'Powercat dropper'
    '8135F126764592BE3DF17200F49140BFB546EC1B2C34A153AA509465406CB46C' = 'Skuld stealer'
    '9577D4CF2D0B2000B63CE597B04CD07A917387BBDE1CF31F8619541A8E9333C3' = 'SILENT stealer (PinkieCraft.exe)'
    '84C4A9DBE24CDAE8E2AD9BD7EB3D116CEA7F5202CD92A49FA3CC005EC585B95A' = 'Exodus archive changed by a stealer'

    # The loader inside the fake Ren'Py games (Cyderes) and the archive of the
    # InProcSvr32 folder (Triage).
    '9E3B296339E25B1BAE1F9D028A17F030DCF2AB25AD46221B37731EA4FDFDE057' = 'fake game (RenEngine loader)'
    '326EC5AEEAFC4C31C234146DC604A849F20F1445E2F973466682CB33889B4E4C' = 'HijackLoader (d3dx9_43.dll)'
    'DB4CCD0E8F03C6D282726BFB4EE9AA15AA41E7A5EDCB49E13FBD0001452CDFA2' = 'HijackLoader (VSDebugScriptAgent170.dll)'
    '1D9B44368BCB31D7A40CB9B92DB52715D6B2660BD34BA016D57AA5CC7E4F8DEE' = 'HijackLoader (InProcSvr32.zip)'

    # What stays after the theft (Deception.Pro) and PavinLoader (Netskope).
    # The signed programs they use, such as gvim.exe, are not malware and not here.
    '61A0CC354845E0A04E510DF283DF6F7E04B0D69FB7EF71A638F9F7145D74E092' = 'Amatera stealer (download.exe)'
    '1140A0D644EEA2168937BAB78F407BF0E97C976B2C1A13DBEC3D56815324F33F' = 'gVim implant (vim64.dll)'
    '3726408A13894B687EB1A7C0410D47BD4B1829013CECC82B4C6352FF8B00BA0E' = 'Needle browser extension (package.crx)'
    '2042FE0A2BBCEB0422AAD77CC317088C1CFB26DAB69F4197E2C995E739A579FC' = 'NetSupport package of the attackers'
    'E0CBA99B1BDC20EE8A22B778427FA4754468439A078F58165E969F07A7412EDF' = 'NetSupport settings of the attackers (client32.ini)'
    '1C085B021DE27FA330804E5ADD96E38DB0DBE8C6C0F40CEBC53F9CB196BDDAA5' = 'PavinLoader installer'
    '7DE7733A96E4CDE79E32A8079CCDA1661E00BB73391595DF78C33926B4916594' = 'PavinLoader installer'
    'A53311077A63B1799C8741A490F3DCC5590EA44AEA2AFD52A7D5C4E0F60C853B' = 'PavinLoader (PhoneNumbers.dll)'
    '9AA2F6DD84846CE54AD64C3A01EB8B0351B814A46BFAF7564AFAACC40FE1E865' = 'PavinLoader (Rebus.dll)'
    '68BBD95B310AA84A8EA40F93025EF72EEE3D7B3ED9DD1EE063FCB74B0300D529' = 'PavinLoader project file'
    'C1D23065D65E777E214C595CE7A4ED5F09AF5BFD8BE9F9405F9474F594E007C4' = 'PavinLoader project file (FileController.csproj)'
    '179048190E35A748FE573BF8F4F20CE8A56B835463AEB20F2E6F005FEE7CB481' = 'PavinLoader archive (FileController.zip)'
}

# What injected Discord code does and the stock client files never do. Checked
# against a clean client: none of these is in its archives or its modules.
$script:DiscordStealerMarkers = @(
    @('(?i)discord(app)?\.com/api/(v\d+/)?webhooks/\d{10,}', 'sends data to a Discord webhook'),
    @('(?i)api\.telegram\.org/bot', 'sends data to a Telegram bot'),
    @('(?i)api\.stripe\.com|paypal_accounts|braintree(-api|gateway)', 'watches card and PayPal entries'),
    @('(?i)remote-auth-gateway', 'watches QR code logins'),
    @('(?i)/auth/login[\s\S]{0,4000}/mfa/totp|/mfa/totp[\s\S]{0,4000}/auth/login', 'watches logins and 2FA codes'),
    @('(?i)webpackChunkdiscord_app[\s\S]{0,600}getToken', 'asks the client for the account token'),
    @('Network\.getResponseBody', 'reads the answers Discord gives to a login'),
    @('(?i)/mfa/codes|codes-verification', 'watches 2FA backup codes'),
    @('(?i)qrCodeContainer', 'interferes with QR code logins'),
    @('(?i)https?://[a-z0-9.-]*(gofile\.io|catbox\.moe)', 'uploads files to a file host'),
    @('(?i)discord-injection|injection-obf|hackirby|window\.__patched', 'names a known Discord injector')
)
$script:DiscordModPattern = '(?i)(betterdiscord|vencord|equicord|powercord|goosemod|replugged|openasar)'

# Windows loads a DLL from the program folder first. Discord ships none of
# these, so a copy beside Discord.exe is there to be loaded by it.
$script:DiscordSideloadNames = @(
    'profapi.dll', 'version.dll', 'winmm.dll', 'dbghelp.dll', 'uxtheme.dll', 'dwmapi.dll', 'cryptbase.dll',
    'cryptsp.dll', 'userenv.dll', 'wtsapi32.dll', 'propsys.dll', 'msimg32.dll', 'winhttp.dll', 'wininet.dll',
    'iphlpapi.dll', 'secur32.dll', 'sspicli.dll', 'netapi32.dll', 'dinput8.dll', 'xinput1_4.dll'
)

# Work folders and markers these stealers leave on the disk. A name can end in
# a wildcard. When files are listed at the end, the folder only counts if one of
# them is inside, because the folder name alone could belong to something else.
$script:StealerLeftovers = @(
    @('LocalAppData', 'nyx-local', 'NyxStealer hides its files in this folder'),
    @('Temp', 'MicrosoftServicingDevicingService', 'the Cipher stealer collects stolen data in this folder; it is not a Windows service'),
    @('Temp', 'X7G8JQW9LFH3YD2KP6ZTQ4VMX5N8WB1RHFJQ.txt', 'the SILENT stealer marks an infected PC with this file'),
    @('LocalAppData', 'X7G8JQW9LFH3YD2KP6ZTQ4VMX5N8WB1RHFJQ.txt', 'the SILENT stealer marks an infected PC with this file'),
    @('AppData', 'X7G8JQW9LFH3YD2KP6ZTQ4VMX5N8WB1RHFJQ.txt', 'the SILENT stealer marks an infected PC with this file'),
    @('Temp', 'WinSysSvc', 'AmcaStealer runs from this folder and calls itself Windows System Service', @('WindowsSystemService.exe', 'resources\app.asar', 'resources\pypython')),
    @('Temp', 'wss_uac.vbs', 'AmcaStealer asks for administrator rights with this script'),
    @('Temp', 'abe_worker_*.py', 'AmcaStealer runs this script to decrypt saved browser passwords'),
    @('Temp', '_abecmd_*.cmd', 'AmcaStealer runs this script to decrypt saved browser passwords'),
    @('Temp', 'abe_hook_*.log', 'log of the DLL AmcaStealer loads into the browser'),
    @('LocalAppData', 'HostService', 'SakuraCraft keeps its own Python in this folder', @('py\python.exe')),
    @('LocalAppData', 'ServiceHelper', 'a Skuld campaign restarts itself from this folder every five minutes', @('runsys.vbs', 'nat1.vbs', 'syshelpers.exe')),
    @('AppData', 'Microsoft\Protect\SecurityHealthSystray.exe', 'Skuld copies itself here under the name of a Windows program'),
    @('Temp', 'hades_error.log', 'log of the HADES stealer'),
    @('Temp', 'hades_logs', 'the HADES stealer collects stolen data in this folder'),
    @('UserProfile', 'SquirrelInteractive.bin', 'Powercat writes data from the Exodus wallet into this file. Treat the recovery phrase as stolen'),
    @('UserProfile', '-ntcache', 'log of the Powercat stealer')
)

# Programs that hide behind a name people trust: the certificate names, and
# who has to sign a program that starts with Windows under that name.
$script:UserWritable = '(?i)\\(appdata|programdata|temp|users\\public|downloads)\\'
$script:FamousVendors = '(?i)(?:^|, ?)(?:CN|O)="?((?:Microsoft|Google|Adobe|Discord|Valve|NVIDIA|Intel|Mozilla|Realtek|Apple)\b[^",]*)'
$script:VendorNames = @(
    @('^Google ?Updat', 'O="?Google', 'Google'),
    @('^Adobe', 'O="?Adobe', 'Adobe'),
    @('^CCleaner', 'Piriform|Gen Digital|Avast|NortonLifeLock', 'CCleaner'),
    @('^(Microsoft ?)?(Edge ?(Update|AutoLaunch)|OneDrive)|^SecurityHealth|^Windows ?(Defender|Security|System|Update)', 'O="?Microsoft', 'Microsoft'),
    @('^Discord(PTB|Canary)?$', 'Discord', 'Discord'),
    @('^NVIDIA|^NvBackend', 'NVIDIA', 'NVIDIA'),
    @('^Realtek|^RtkAud', 'Realtek', 'Realtek')
)
$script:KnownAutoruns = @(
    @('^WindowsSystemService$', '(?i)WindowsSystemService\.exe', 'AmcaStealer starts with Windows through this entry'),
    @('^Realtek HD Audio Universal Service$', '(?i)\\appdata\\', 'Skuld starts with Windows through this entry; it is not from Realtek'),
    @('^MNO Security notification icon( [0-9A-Fa-f]{32})?$', '.', 'the malware that stays after the theft starts through this entry; Windows has no program with this name'),
    @('^Display Calibration$', '(?i)javaw?(\.exe)?"?\s|\\GameDVR\\|\\Xeno\\', 'Powercat starts with Windows through this entry; Windows calibrates displays without Java')
)

# Wallet programs the Discord stealers change: name, folder, licence file and
# the site to get a clean copy from. Skuld, Pentagon and Powercat swap
# app.asar, and the changed copy reads its orders from the licence file.
$script:WalletApps = @(
    @('Exodus', 'exodus', 'LICENSE', 'exodus.com'),
    @('Atomic Wallet', 'Programs\atomic', 'LICENSE.electron.txt', 'atomicwallet.io')
)
$script:WalletNeedles = @(
    @('discord.com/api/webhooks/', 'it sends data to a Discord webhook'),
    @('discordapp.com/api/webhooks/', 'it sends data to a Discord webhook'),
    @('api.telegram.org/bot', 'it sends data to a Telegram bot'),
    @('hackirby', 'it contains the code of a known wallet injector'),
    @('Exodus Injection', 'it contains the code of a known wallet injector'),
    @('exodus injection', 'it contains the code of a known wallet injector'),
    @('Atomic Injection', 'it contains the code of a known wallet injector'),
    @('atomic injection', 'it contains the code of a known wallet injector'),
    @('SquirrelInteractive.bin', 'it writes wallet data into a hidden log'),
    @('wallets-gate.io', 'it contacts a known wallet thief'),
    @('pentagon.cy', 'it contacts a known wallet thief')
)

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

$script:FamilyNeedles      = @($script:KnownC2Domains) + @($script:FamilyMarkers)
$script:FamilyNeedlesLower = @($script:FamilyNeedles | ForEach-Object { $_.ToLowerInvariant() })
$script:FamilyScanExtensions = @('.exe', '.dll', '.bat', '.cmd', '.ps1', '.vbs', '.js', '.hta', '.wsf')
$script:IndicatorPattern  = ($script:KnownC2 + $script:KnownC2Domains + @(
    'Berok.exe', 'Retev.exe', 'TulumPeynirliSalad', 'DurumcuBabaSeveriz', 'BurataSalat',
    'LoaderFuncs', 'MainStub', 'Luckyware', 'VccLibaries', 'PFNMX_', 'PFNX_', 'c:\windows\cldapi.dll'
) | ForEach-Object { [regex]::Escape($_) }) -join '|'
$script:HostsBlockStart = '# MrBeastScamRemover C2 block start'
$script:HostsBlockEnd   = '# MrBeastScamRemover C2 block end'

# The fake game. A download that looks like a game, a mod or a crack is built
# with the Ren'Py engine. It hands over to MSBuild, a real Microsoft program,
# and leaves a signed program of another company beside a changed DLL in a
# folder called InProcSvr32. The program has a different name on every PC. The
# folder, and the way it starts again, stay the same.
$script:GameKitFolder = 'InProcSvr32'
$script:GameKitPath   = '(?i)[\\/]InProcSvr32(?=[\\/"'']|\s|$)'
$script:GameDropper   = '(?i)^(goat_aisle_\w+(\.\w+)?|[a-z]{3,12}_[a-z]{3,12}_\d{3,6}\.exe)$'
$script:GameTwins     = @('broker_crypt_v4_i386')

# Where the fake games were downloaded and what they talk to: a victim whose
# account sent the MrBeast message, Malwarebytes and Cyderes. Only looked up in
# the DNS cache, never contacted and not part of the hosts block.
$script:GameDomains = @(
    'gamezklop.cc', 'login.orbitalframework.cc', 'analyticstrack-pzh.click', 'go.zovo.ink', 'dodi-repacks.site',
    'downpro.net', 'macisofile.sbs', 'visitmama.blog', 'visitmama.guru', 'getgamerfree.com', 'fullgames.digital',
    'flingbase.net', 'citronemu.com', 'filemodo.xyz', 'p03sil.cyou', 'wimsedas.xyz', 'againstmor.store'
)

# What the programs that stay behind talk to, and where PavinLoader comes from:
# Deception.Pro, Malwarebytes and Netskope. Only looked up in the DNS cache and
# in the open connections. Not part of the hosts and firewall block.
$script:AfterDomains = @(
    'satalink.click', 'cgroupset.cfd', 'hostrack.in.net', 'semsdraw.lat', 'danfcrowed.skin', 'swiftnodehm.top', 'glowskinco.cc',
    'twinty27.christmas', 'backbonedvariety.skin', 'tewiascomp.blog', 'lourohamiv.blog', 'dafoogrupa.blog', 'docardebiary.blog',
    'skeegulduz.blog', 'perfectverified.com', 'catalyst-pro.lat', 'twigoamwu.cfd', 'trusaifi.cfd', 'stellar-minds.cfd', 'pinnacle-labs.lat',
    'nexahub.lat', 'fimwoglea.shop', 'velodium.lat', 'rpcsecnoweb.pro', 'more-arpc.icu', 'echo-systems.cfd', 'kelemet.shop', 'zarwieciv.cfd'
)
$script:AfterAddresses = @('5.35.33.103', '188.137.178.48')
$script:StayFolders = New-Object System.Collections.Generic.List[string]

# Names Defender gives to password stealers and to the loaders that bring them.
$script:StealerThreats = '(?i)^(PWS|TrojanSpy|Spyware):|stealer|RenpyLoader|RenEngine|Pavin|HijackLoader|Penguish|Lumma|Amatera|Rhadamanthys|Vidar|Skuld|TokenGrab'
$script:FamilyPlaces = '(?i)\\InProcSvr32(\\|$)|\\Adobe\\ARM\\AdobeARM|\\WinSysSvc\\|\\nyx-local\\|\\discord(ptb|canary)?\\app-[^;]*\\(discord_desktop_core|app\.asar|core\.asar)|\\(setup|update|installer|svchost|wuauclt|msupdate|sysprep|runtime|winhlp|wsc)[-_][0-9a-f]{6,}\\jli\.dll'
$script:InfectionStart = $null
$script:InstalledPlaces = $null
$script:Looked = 0

$script:QuietPaths = @()
if ($PSCommandPath) {
    # Its own folder, but only when that is a folder of its own. Unpacked
    # straight into Downloads, it would leave out everything beside it.
    $script:QuietPaths += $PSCommandPath
    $ownFolder = (Split-Path -Parent $PSCommandPath).TrimEnd('\')
    if ($ownFolder -match '(?i)\\[^\\]*MrBeast[^\\]*(\\src)?$') { $script:QuietPaths += $ownFolder }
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
    Send-UiEvent 'Check' $Name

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

    if ($script:Ui) {
        Send-UiEvent 'Ask' @{ Question = $Question }
        [void]$script:Ui.Reply.WaitOne()
        return [string]$script:Ui.Answer
    }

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

    if (-not $script:SilentScan) { Send-UiEvent 'Finding' $finding }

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
        if ($quiet -and ($full + '\').StartsWith($quiet + '\', [StringComparison]::OrdinalIgnoreCase)) { return $true }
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
    $kept = [regex]::Replace($sample, '[^\p{L} ]+', '').Length

    return [Math]::Round($kept / $sample.Length, 3)
}

function Get-LoaderScore {
    param([string]$Text, [string]$Name, [long]$Size)

    $score   = 0
    $strong  = $false
    $reasons = New-Object System.Collections.Generic.List[string]

    if (-not $Text) { $Text = '' }

    # Plain word searches first. They are many times faster than a pattern, and
    # nearly every script on a normal PC has none of these words.
    $low = $Text.ToLowerInvariant()

    if ($Name -match '^[A-Z]\d{3}\.ps1$') {
        $score += 3
        $strong = $true
        $reasons.Add('loader filename pattern')
    }

    if ($Size -gt 300KB) { $score += 1 }

    if ($low.Contains('scriptblock') -and $low -match 'scriptblock\s*::\s*create') {
        $score += 3
        $strong = $true
        $reasons.Add('script block built at runtime')
    }

    if ($low.Contains('virtualalloc') -and $low.Contains('createthread')) {
        $score += 3
        $strong = $true
        $reasons.Add('allocates and runs shellcode')
    }

    if ($low.Contains('downloaddata') -or $low.Contains('downloadstring') -or $low.Contains('downloadfile') -or $low.Contains('invoke-webrequest')) {
        $score += 2
        $reasons.Add('downloads a remote payload')
    }

    if ($low.Contains('frombase64string') -and ($low.Contains('aesmanaged') -or $low.Contains('aes.create') -or $low.Contains('rijndaelmanaged'))) {
        $score += 2
        $reasons.Add('AES + base64 decryption')
    }

    if ($low.Contains('cloudtrust') -or $low.Contains('verifying you are human') -or $low.Contains('verify you are human')) {
        $score += 4
        $strong = $true
        $reasons.Add('fake verification page strings')
    }

    if ($low.Contains('bypass') -and ($low -match '(-ep|executionpolicy)\s+bypass') -and ($low -match '(-w\s+h\b|windowstyle\s+hidden)')) {
        $score += 3
        $reasons.Add('hidden PowerShell with policy bypass')
    }

    if ($low.Contains('getconsolewindow') -and $low.Contains('showwindow')) {
        $score += 2
        $reasons.Add('hides its console window')
    }

    if ($low.Contains('tr1991')) {
        $score += 3
        $strong = $true
        $reasons.Add('loader class name TR1991')
    }

    $ratio = 0
    if ($Size -ge 200KB) { $ratio = Get-ObfuscationRatio $Text }
    if ($ratio -ge 0.90) {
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
    $downloads    = ($n -match '\b(irm|iwr|invoke-restmethod|invoke-webrequest|downloadstring|downloadfile|net\.webclient|webclient|start-bitstransfer)\b')
    $runsInline   = ($n -match '(\|\s*(iex|invoke-expression|powershell|pwsh|cmd|sh|bash)\b|\|\s*&\s*\(?\s*(iex|invoke-expression)\b|\biex\s*\(|\binvoke-expression\b|&\s*\(?\s*(irm|iwr|invoke-restmethod|invoke-webrequest|downloadstring|downloadfile)\b)')
    $obfIex       = (($n -match '&\s*\(?\s*iex\b') -and ($c -notmatch '\biex\b'))
    # & (gcm ir*m) runs irm without naming it.
    $wildcard     = ($n -match '&\s*\(?\s*(gcm|get-command)\s+(-name\s+)?[\w-]*[*?][\w*?-]*')

    # A bare download-and-run cradle is common in legitimate install docs, so
    # it is only one signal. Hidden or encoded PowerShell, remote mshta or
    # msiexec, or the browser-cache batch trick push it over the threshold.
    if ($downloads -and $runsInline -and $hasUrl) {
        $score += 3
        $signals.Add('downloads and runs code in one line')
    }

    if ($wildcard) {
        $score += 3
        $signals.Add('hides the name of a command behind a wildcard')
        if ($hasUrl) { $score += 3; $signals.Add('downloads and runs code in one line') }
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

    if ($n -match 'i am not a robot\s*-\s*cloudflare id|starting cloudflare verification') {
        $score += 6
        $signals.Add('fake Cloudflare terminal verification banner')
    }

    if (($n -match 'conhost(\.exe)?\b') -and ($n -match '--headless') -and ($n -match '\b(powershell|pwsh)\b')) {
        $score += 5
        $signals.Add('starts a headless console that runs PowerShell')
    }

    if ($downloads -and $hasUrl -and ($c -match 'attrib\s+\+h\s+\+s') -and ($n -match 'currentversion\\run')) {
        $score += 4
        $signals.Add('downloads, hides a folder and adds a Run key')
    }

    # curl saves a batch file and the same line runs it. One-line installers
    # do that too, so that alone stays below the threshold.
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
        if ($n -match '\bstart\b[^&|]*\s/min\b') {
            $score += 2
            $signals.Add('starts a minimized command window')
        }
    }

    if (($n -match '\bcopy\b[^&|]*\\finger\.exe\b') -or ($n -match '\bfinger(\.exe)?\s+\S*@\S+\s*\|\s*cmd\b')) {
        $score += 6
        $signals.Add('uses the Windows finger tool to fetch commands')
    }

    # curl output goes straight into PowerShell, or a long run of spaces
    # pushes the command out of view and leaves a harmless path in the box.
    $spaced = $c -replace '["'']', ' '
    if ($spaced -match '\bcurl(\.exe)?\s[^|]*https?://[^|]*\|\s*(powershell|pwsh|cmd|iex)(\.exe)?\b') {
        $score += 4
        $signals.Add('curl sends a web page straight into a command window')
    }
    if ($hasUrl -and ($c -match 'https?://[^\r\n]*\S[ \t\u00a0]{40,}\S')) {
        $score += 3
        $signals.Add('long run of spaces hides the command from view')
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

function Get-SignerClaim {
    param([string]$Path)

    # Who a program says it is from. This reads the certificate and does not
    # check it, so it is quick even for a 200 MB program.
    $claim = [pscustomobject]@{ Subject = ''; SelfSigned = $false; Famous = '' }
    $certificate = $null
    try { $certificate = [Security.Cryptography.X509Certificates.X509Certificate]::CreateFromSignedFile($Path) } catch { return $claim }
    $claim.Subject = [string]$certificate.Subject
    $claim.SelfSigned = ($claim.Subject -and $claim.Subject -ceq [string]$certificate.Issuer)
    if ($claim.Subject -match $script:FamousVendors) { $claim.Famous = $Matches[1].Trim() }
    return $claim
}

function Get-ImpostorVerdict {
    param([string]$Name, [string]$Command)

    # Anyone can name an entry after Google or Microsoft. The signature of the
    # program it starts tells whether that is true.
    $verdict = [pscustomobject]@{ High = $false; Reason = ''; Program = (Get-CommandTargetPath $Command); Folder = '' }
    $stay = Get-StartVerdict $Command
    if ($stay.Reason) {
        $verdict.High = $stay.High
        $verdict.Reason = $stay.Reason
        $verdict.Program = $stay.Program
        $verdict.Folder = $stay.Folder
    }
    foreach ($known in $script:KnownAutoruns) {
        if ($Name -match $known[0] -and $Command -match $known[1]) {
            $verdict.High = $true
            $verdict.Reason = $known[2]
            return $verdict
        }
    }
    if ($verdict.Reason) { return $verdict }
    $program = $verdict.Program
    if (-not $program -or $program -notmatch $script:UserWritable -or -not (Test-Path -LiteralPath $program -PathType Leaf)) { return $verdict }

    $claim = Get-SignerClaim $program
    if ($claim.SelfSigned -and $claim.Famous) {
        $verdict.High = $true
        $verdict.Reason = 'its certificate says {0}, but it was not issued to them' -f $claim.Famous
        return $verdict
    }
    foreach ($vendor in $script:VendorNames) {
        if ($Name -notmatch $vendor[0]) { continue }
        if ($claim.Subject -match $vendor[1] -and (Test-IsSigned $program)) { return $verdict }
        $verdict.High = $true
        $verdict.Reason = 'it uses the name of {0}, but {0} did not sign the program' -f $vendor[2]
        return $verdict
    }
    $company = ''
    try { $company = [string][Diagnostics.FileVersionInfo]::GetVersionInfo($program).CompanyName } catch { }
    if ($company -match '(?i)^Microsoft Corp' -and -not (Test-IsSigned $program)) {
        $verdict.Reason = 'the program says it is from Microsoft, but it is not signed'
        return $verdict
    }
    $borrowed = Get-BorrowedVerdict $program
    if ($borrowed.Reason) {
        $verdict.High = $borrowed.High
        $verdict.Reason = $borrowed.Reason
        $verdict.Folder = $borrowed.Folder
    }
    return $verdict
}

function Add-ImpostorProgram {
    param($Verdict)

    # The entry is only half of it. The program goes too, unless it is a
    # signed one that the malware merely uses, such as java or PowerShell.
    $program = [string]$Verdict.Program
    if (-not $Verdict.High -or $program -notmatch $script:UserWritable) { return }
    if ($Verdict.Folder) {
        Add-Finding -Rule 'IMPOSTOR-PROGRAM' -Severity High -Category File `
            -Title 'Malware behind a real program' -Target $Verdict.Folder `
            -Detail ('{0}: {1}' -f (Split-Path -Leaf $program), $Verdict.Reason)
        return
    }
    if (-not (Test-Path -LiteralPath $program -PathType Leaf) -or (Test-IsSigned $program)) { return }
    Add-Finding -Rule 'IMPOSTOR-PROGRAM' -Severity High -Category File `
        -Title 'Program that hides behind a trusted name' -Target $program `
        -Detail $Verdict.Reason -Sha256 (Get-FileSha256 $program)
}

function Get-JavaProgramPath {
    param([string]$Command)

    # The file a java command starts. Class path lists belong to normal
    # programs and games, so they are left out.
    if ($Command -notmatch '(?i)(^|[\\/"\s])javaw?(\.exe)?"?\s') { return '' }
    foreach ($option in @('-jar', '-cp', '-classpath')) {
        if ($Command -notmatch ('(?i)\s' + $option + '\s+(?:"([^"]+)"|(\S+))')) { continue }
        $value = [string]$Matches[1]
        if (-not $value) { $value = [string]$Matches[2] }
        if ($value -match ';') { return '' }
        return $value
    }
    return ''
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
    if ($c -match $script:GameKitPath) { $score += 6; $reasons.Add('starts the malware of the fake game') }
    if ($c -match '(^|[\\/"\s])msbuild(\.exe)?"?\s.*\\(temp|appdata|programdata|public)\\.*(proj|\.xml|\.targets|\.props)\b') { $score += 6; $reasons.Add('MSBuild runs a hidden project') }

    # The same trick with MSBuild renamed, with a console nobody sees, and with
    # AutoIt running a file that is named like part of an app.
    if ($c -notmatch 'msbuild|dotnet|devenv' -and $c -match '\\[^\\/:"]+\.exe"?\s(?=.*[a-z0-9_.-]+\.[a-z]{2,3}proj\b)(?=.*(/|-)(nologo|nr:false|nodereuse:false)\b)') { $score += 6; $reasons.Add('MSBuild under another name runs a hidden project') }
    if ($c -match 'conhost(\.exe)?"?\s.*--headless' -and $c -match '\\(appdata|programdata|temp|public)\\.+\.(cmd|bat|vbs|js|wsf|ps1)\b') {
        $score += 2
        $reasons.Add('runs a script in a window nobody can see')
        if ($c -match '\\[a-z]+_[0-9a-f]{4}\.(cmd|bat)\b') { $score += 2; $reasons.Add('named like the files of PavinLoader') }
    }
    if ($c -match 'autoit3(_x64)?(\.exe)?"?\s.*\.asar\b') { $score += 6; $reasons.Add('AutoIt runs a script that was hidden on purpose') }

    $jar = Get-JavaProgramPath $CommandLine
    if ($jar -match '(?i)\.(dll|exe|sys|scr|ocx|png|jpe?g|ico|gif|txt|log|dat|tmp)$') {
        $score += 6
        $reasons.Add('Java starts a file disguised as .' + $Matches[1].ToLowerInvariant())
    } elseif ($jar -match $script:UserWritable) {
        $score += 2
        $reasons.Add('Java starts a program from a user folder')
    }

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

function Get-DiscordMarkerHits {
    param([string]$Text)

    if (-not $Text) { return }
    foreach ($marker in $script:DiscordStealerMarkers) {
        if ($Text -match $marker[0]) { $marker[1] }
    }
}

function Read-AsarArchive {
    param([string]$Path)

    # An .asar file is a JSON index followed by the files it lists. Discord
    # writes the SHA-256 of every file into that index.
    $archive = [pscustomobject]@{ Valid = $false; Bytes = $null; Base = 0; Entries = @() }
    try {
        $archive.Bytes = [IO.File]::ReadAllBytes($Path)
        $bytes = $archive.Bytes
        if ($bytes.Length -lt 20 -or [BitConverter]::ToUInt32($bytes, 0) -ne 4) { return $archive }
        $headerSize = [BitConverter]::ToUInt32($bytes, 4)
        $jsonSize = [BitConverter]::ToUInt32($bytes, 12)
        if ($jsonSize -lt 2 -or $jsonSize -gt 8MB -or (16 + $jsonSize) -gt $bytes.Length) { return $archive }
        $archive.Base = 8 + $headerSize
        $index = [Text.Encoding]::UTF8.GetString($bytes, 16, [int]$jsonSize) | ConvertFrom-Json -ErrorAction Stop
    } catch { return $archive }

    $entries = New-Object System.Collections.Generic.List[object]
    $queue = New-Object System.Collections.Generic.Queue[object]
    $queue.Enqueue(@('', $index.files))
    while ($queue.Count -gt 0) {
        $prefix, $files = $queue.Dequeue()
        if (-not $files) { continue }
        foreach ($property in $files.PSObject.Properties) {
            $node = $property.Value
            if ($node.PSObject.Properties['files']) { $queue.Enqueue(@(($prefix + $property.Name + '/'), $node.files)); continue }
            if (-not $node.PSObject.Properties['offset']) { continue }
            $hash = ''
            if ($node.PSObject.Properties['integrity']) { $hash = [string]$node.integrity.hash }
            $entries.Add([pscustomobject]@{ Name = $prefix + $property.Name; Offset = [long]$node.offset; Size = [long]$node.size; Hash = $hash })
        }
    }
    $archive.Entries = $entries.ToArray()
    $archive.Valid = $true
    return $archive
}

function Get-AsarVerdict {
    param([string]$Path)

    $verdict = [pscustomobject]@{ Kind = 'stock'; High = $false; Reasons = New-Object System.Collections.Generic.List[string] }
    $archive = Read-AsarArchive -Path $Path
    if (-not $archive.Valid) {
        # A file in use can be unreadable. That says nothing about it.
        if ($archive.Bytes -and $archive.Bytes.Length -gt 0) {
            $verdict.Kind = 'modified'
            $verdict.Reasons.Add('it is not a readable Discord archive')
        }
        return $verdict
    }

    $text = [Text.Encoding]::GetEncoding(28591).GetString($archive.Bytes)
    foreach ($marker in @(Get-DiscordMarkerHits -Text $text)) {
        $verdict.Reasons.Add($marker)
        $verdict.High = $true
    }

    $changed = New-Object System.Collections.Generic.List[string]
    $sha = [Security.Cryptography.SHA256]::Create()
    try {
        foreach ($entry in $archive.Entries) {
            if (-not $entry.Hash) { continue }
            $start = $archive.Base + $entry.Offset
            if ($entry.Offset -lt 0 -or $entry.Size -lt 0 -or ($start + $entry.Size) -gt $archive.Bytes.Length) { $changed.Add($entry.Name); continue }
            $actual = [BitConverter]::ToString($sha.ComputeHash($archive.Bytes, [int]$start, [int]$entry.Size)) -replace '-', ''
            if ($actual -ine $entry.Hash) { $changed.Add($entry.Name) }
        }
    } finally { $sha.Dispose() }
    if ($changed.Count -gt 0) {
        $verdict.Reasons.Add('its own checksum does not match for ' + (($changed | Select-Object -First 3) -join ', '))
    }

    if ($verdict.High) { $verdict.Kind = 'suspicious' }
    elseif ($text -match $script:DiscordModPattern -and $archive.Bytes.Length -lt 512KB) { $verdict.Kind = 'mod' }
    elseif ($changed.Count -gt 0) { $verdict.Kind = 'modified' }
    return $verdict
}

function Get-UpdateAddressOverride {
    param([string]$Text)

    # Discord reads its update server from settings.json when the key is
    # there. A stock install has no such key.
    foreach ($match in [regex]::Matches($Text, '(?i)"(?:NEW_)?UPDATE_ENDPOINT"\s*:\s*"([^"]*)"')) {
        $address = $match.Groups[1].Value -replace '\\/', '/'
        if ($address -and $address -notmatch '(?i)^https://([a-z0-9-]+\.)*discord(app)?\.com(/|$)') { $address }
    }
}

function Remove-UpdateAddress {
    param([string]$Text)

    $clean = [regex]::Replace($Text, '(?i)\s*"(?:NEW_)?UPDATE_ENDPOINT"\s*:\s*"[^"]*"\s*,', '')
    return [regex]::Replace($clean, '(?i),?\s*"(?:NEW_)?UPDATE_ENDPOINT"\s*:\s*"[^"]*"', '')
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

    # A mod loader is short and only points at the mod. A stealer that merely
    # mentions a mod does not get this pass.
    $markers = @(Get-DiscordMarkerHits -Text $Text)
    if ($markers.Count -eq 0 -and $Text.Length -lt 8192 -and $Text -match $script:DiscordModPattern -and
        $Text -match '(?i)(require|asar|inject|patcher)' -and
        $Text -notmatch '(?i)(api/webhooks|child_process|execSync|spawnSync)') {
        $verdict.Kind = 'mod'
        return $verdict
    }
    foreach ($marker in $markers) {
        $verdict.Reasons.Add($marker)
        $verdict.High = $true
    }

    $network     = $false
    $credentials = $false

    if ($Text -match '(?i)discord(app)?\.com/api/(v\d+/)?webhooks' -and $verdict.Reasons -notcontains 'sends data to a Discord webhook') {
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
    return ($PSPath -replace '^(Microsoft\.PowerShell\.Core\\)?Registry::', '' -replace '^HKCU:', (Get-UserHive) -replace '^HKLM:', 'HKEY_LOCAL_MACHINE' -replace '^HKCR:', 'HKEY_CLASSES_ROOT')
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

            $title = 'Stage 2 payload'
            if (-not $high) {
                $claim = Get-SignerClaim $file.FullName
                if ($claim.SelfSigned -and $claim.Famous) {
                    $title = 'Program with a forged certificate'
                    $reason = 'the certificate says {0}, but it was not issued to them' -f $claim.Famous
                    $high = $true
                }
            }

            if ($high) {
                $hash = Get-FileSha256 $file.FullName
                if ($script:KnownHashes.ContainsKey($hash)) {
                    $reason = 'known sample: ' + $script:KnownHashes[$hash]
                }

                $detail = ('{0}, {1}' -f (Format-Size $file.Length), $file.LastWriteTime.ToString('yyyy-MM-dd HH:mm'))
                if ($reason) { $detail += ' - ' + $reason }

                Add-Finding -Rule 'PAYLOAD-EXE' -Severity High -Category File `
                    -Title $title -Target $file.FullName -Detail $detail -Sha256 $hash `
                    -Removable -Action 'Quarantine' -ActionLabel 'move to quarantine'
                continue
            }

            # Unsigned and recently written in Temp is worth a look, but not
            # worth deleting without the user reading it first.
            if ($file.FullName.StartsWith($env:TEMP, [StringComparison]::OrdinalIgnoreCase)) {
                $age = (Get-Date) - $file.LastWriteTime
                if ($age.TotalDays -le 30 -and -not (Test-IsSigned $file.FullName)) {
                    $hash = Get-FileSha256 $file.FullName
                    if ($hash -and $script:KnownHashes.ContainsKey($hash)) {
                        Add-Finding -Rule 'PAYLOAD-EXE' -Severity High -Category File `
                            -Title 'Known stealer program' -Target $file.FullName `
                            -Detail ('known sample: ' + $script:KnownHashes[$hash]) -Sha256 $hash `
                            -Removable -Action 'Quarantine' -ActionLabel 'move to quarantine'
                        continue
                    }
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

function Test-DiscordPrograms {
    param([string]$Folder, [hashtable]$Seen)

    # Every program and DLL Discord ships is signed, so an unsigned one in its
    # folder came from somewhere else or was changed.
    $files = @(Get-ChildItem -LiteralPath $Folder -File -Force -ErrorAction SilentlyContinue |
        Where-Object { @('.dll', '.exe') -contains $_.Extension.ToLowerInvariant() })
    foreach ($file in $files) {
        $key = $file.FullName.ToLowerInvariant()
        if ($Seen.ContainsKey($key)) { continue }
        $Seen[$key] = $true

        if ($script:DiscordSideloadNames -contains $file.Name.ToLowerInvariant()) {
            Add-Finding -Rule 'DISCORD-DLL' -Severity High -Category Discord `
                -Title 'System DLL name inside the Discord client folder' -Target $file.FullName `
                -Detail ('{0} is a Windows system DLL, not part of a stock Discord install. After the cleanup, change the Discord password and revoke sessions.' -f $file.Name) `
                -Sha256 (Get-FileSha256 $file.FullName)
            continue
        }
        if (Test-IsSigned $file.FullName) { continue }

        $hash = Get-FileSha256 $file.FullName
        if ($hash -and $script:KnownHashes.ContainsKey($hash)) {
            Add-Finding -Rule 'DISCORD-PROGRAM' -Severity High -Category Discord `
                -Title 'Known stealer inside the Discord client folder' -Target $file.FullName `
                -Detail ('known sample: ' + $script:KnownHashes[$hash]) -Sha256 $hash
        } else {
            Add-Finding -Rule 'DISCORD-PROGRAM' -Severity Medium -Category Discord `
                -Title 'Unsigned program in the Discord client folder' -Target $file.FullName `
                -Detail 'Discord signs all of its programs, so this one was added or changed. If you say yes, reinstall Discord from discord.com afterwards.' -Sha256 $hash
        }
    }
}

function Test-DiscordResources {
    param([string]$Folder, [hashtable]$Seen)

    if (-not (Test-Path -LiteralPath $Folder)) { return }

    # app.asar starts the client. Some stealers put a folder named "app" next
    # to it, or change package.json there, so that their code starts first.
    $appFolder = Join-Path $Folder 'app'
    $archive = Join-Path $Folder 'app.asar'
    if (Test-Path -LiteralPath $appFolder -PathType Container) {
        $main = 'index.js'
        try {
            $package = Get-TextHead -Path (Join-Path $appFolder 'package.json') | ConvertFrom-Json -ErrorAction Stop
            if ($package.main) { $main = [string]$package.main }
        } catch { }
        $text = ''
        try { $text = Get-TextHead -Path (Join-Path $appFolder $main) -Bytes 2MB } catch { }
        $verdict = Get-DiscordClientVerdict -Text $text
        # The start file can be a clean looking line that loads another one.
        foreach ($file in @(Get-ChildItem -LiteralPath $appFolder -File -Filter '*.js' -ErrorAction SilentlyContinue | Select-Object -First 20)) {
            foreach ($hit in @(Get-DiscordMarkerHits -Text (Get-TextHead -Path $file.FullName -Bytes 2MB))) {
                if (-not $verdict.Reasons.Contains($hit)) { $verdict.Reasons.Add($hit) }
                $verdict.High = $true
                $verdict.Kind = 'suspicious'
            }
        }
        $after = ''
        if (-not (Test-Path -LiteralPath $archive)) { $after = ' app.asar is missing, so reinstall Discord from discord.com afterwards.' }

        if ($verdict.Kind -eq 'mod') {
            Add-Finding -Rule 'DISCORD-MOD' -Severity Info -Category Discord `
                -Title 'Discord client mod detected' -Target $appFolder `
                -Detail 'the folder loads a known client mod. A mod is not malware, but a stolen token works with or without one.'
        } elseif ($verdict.High) {
            Add-Finding -Rule 'DISCORD-APP-FOLDER' -Severity High -Category Discord `
                -Title 'Extra Discord start folder that looks like a token stealer' -Target $appFolder `
                -Detail ('{0}: {1}.{2}' -f $main, (($verdict.Reasons | Select-Object -First 4) -join '; '), $after)
        } else {
            Add-Finding -Rule 'DISCORD-APP-FOLDER' -Severity Medium -Category Discord `
                -Title 'Extra Discord start folder' -Target $appFolder `
                -Detail ('a stock Discord install has only app.asar here. Say no if you installed a client mod.{0}' -f $after)
        }
    }

    foreach ($file in @(Get-ChildItem -LiteralPath $Folder -File -Filter '*.asar' -ErrorAction SilentlyContinue)) {
        Test-DiscordArchive -Path $file.FullName -Seen $Seen
    }
}

function Test-DiscordArchive {
    param([string]$Path, [hashtable]$Seen)

    $key = $Path.ToLowerInvariant()
    if ($Seen.ContainsKey($key)) { return }
    $Seen[$key] = $true

    $verdict = Get-AsarVerdict -Path $Path
    $why = ($verdict.Reasons | Select-Object -First 4) -join '; '
    if ($verdict.Kind -eq 'mod') {
        Add-Finding -Rule 'DISCORD-MOD' -Severity Info -Category Discord `
            -Title 'Discord client mod detected' -Target $Path `
            -Detail 'the archive belongs to a known client mod. A mod is not malware, but a stolen token works with or without one.'
    } elseif ($verdict.High) {
        Add-Finding -Rule 'DISCORD-ARCHIVE' -Severity High -Category Discord `
            -Title 'Discord program archive contains stealer code' -Target $Path `
            -Detail ('{0}. Discord does not start without this file: reinstall it from discord.com afterwards.' -f $why) -Sha256 (Get-FileSha256 $Path)
    } elseif ($verdict.Kind -eq 'modified') {
        Add-Finding -Rule 'DISCORD-ARCHIVE' -Severity Medium -Category Discord `
            -Title 'Discord program archive was changed' -Target $Path `
            -Detail ('{0}. If you did not install a mod, say yes and reinstall Discord from discord.com afterwards.' -f $why) -Sha256 (Get-FileSha256 $Path)
    }
}

function Test-DiscordModules {
    param([string]$Modules, [hashtable]$Seen)

    # Discord starts all of its modules, not just the core. Any of them can
    # carry the injected code, and a repaired index.js would hide that.
    foreach ($module in @(Get-ChildItem -LiteralPath $Modules -Directory -ErrorAction SilentlyContinue)) {
        $isCore = $module.Name -like 'discord_desktop_core*'
        $folders = @($module.FullName)
        $folders += @(Get-ChildItem -LiteralPath $module.FullName -Directory -ErrorAction SilentlyContinue | ForEach-Object { $_.FullName })
        foreach ($folder in $folders) {
            if ($isCore) {
                $package = Join-Path $folder 'package.json'
                if (Test-Path -LiteralPath $package) {
                    $main = ''
                    try { $main = [string](Get-TextHead -Path $package | ConvertFrom-Json -ErrorAction Stop).main } catch { }
                    if ($main -and $main -notmatch '^(\./)?index\.js$') {
                        Add-Finding -Rule 'DISCORD-PACKAGE' -Severity High -Category Discord `
                            -Title 'Discord starts a different file' -Target $package `
                            -Detail ('package.json starts {0}. The stock client starts index.js.' -f $main) -Data @{ Main = $main }
                    }
                }
                foreach ($file in @(Get-ChildItem -LiteralPath $folder -File -Filter '*.asar' -ErrorAction SilentlyContinue)) {
                    Test-DiscordArchive -Path $file.FullName -Seen $Seen
                }
                continue
            }
            foreach ($file in @(Get-ChildItem -LiteralPath $folder -File -Filter '*.js' -ErrorAction SilentlyContinue)) {
                $key = $file.FullName.ToLowerInvariant()
                if ($Seen.ContainsKey($key)) { continue }
                $Seen[$key] = $true
                $hits = @(Get-DiscordMarkerHits -Text (Get-TextHead -Path $file.FullName -Bytes 2MB))
                if ($hits.Count -eq 0) { continue }
                Add-Finding -Rule 'DISCORD-MODULE' -Severity High -Category Discord `
                    -Title 'Discord module contains stealer code' -Target $file.FullName `
                    -Detail ('{0}: {1}. Reinstall Discord from discord.com afterwards to get a clean copy.' -f $module.Name, (($hits | Select-Object -First 4) -join '; ')) `
                    -Sha256 (Get-FileSha256 $file.FullName)
            }
        }
    }
}

function Test-DiscordClient {
    param([string[]]$Roots = @(), [string[]]$Settings = @())

    Start-Check 'Discord client files'

    if (($null -eq $Roots -or $Roots.Count -eq 0) -and $Settings.Count -eq 0 -and $env:APPDATA) {
        foreach ($name in @('discord', 'discordptb', 'discordcanary', 'discorddevelopment')) {
            $Settings += (Join-Path $env:APPDATA ($name + '\settings.json'))
        }
    }
    foreach ($file in $Settings) {
        if (-not (Test-Path -LiteralPath $file)) { continue }
        $address = @(Get-UpdateAddressOverride -Text (Get-TextHead -Path $file -Bytes 1MB)) | Select-Object -First 1
        if ($address) {
            Add-Finding -Rule 'DISCORD-UPDATER' -Severity Medium -Category Discord `
                -Title 'Discord takes its updates from another server' -Target $file `
                -Detail ('the update address is {0}. Some client mods set this; if you did not, changed files can come back after a cleanup.' -f $address)
        }
    }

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

        Test-DiscordPrograms -Folder $root -Seen $seen

        $apps = @(Get-ChildItem -LiteralPath $root -Directory -Filter 'app-*' -ErrorAction SilentlyContinue)
        foreach ($app in $apps) {
            Test-DiscordPrograms -Folder $app.FullName -Seen $seen
            Test-DiscordResources -Folder (Join-Path $app.FullName 'resources') -Seen $seen

            $modules = Join-Path $app.FullName 'modules'
            if (-not (Test-Path -LiteralPath $modules)) { continue }
            Test-DiscordModules -Modules $modules -Seen $seen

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
                        $text = Get-TextHead -Path $index -Bytes 2MB
                        $verdict = Get-DiscordClientVerdict -Text $text
                        if ($verdict.Kind -ne 'mod' -and $text.Length -gt 100KB) {
                            $verdict.Kind = 'suspicious'
                            $verdict.High = $true
                            $verdict.Reasons.Insert(0, ('it is {0}, the stock file is one line' -f (Format-Size $text.Length)))
                        }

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

                    $text = Get-TextHead -Path $file.FullName -Bytes 2MB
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

function Get-LootCategories {
    param([string[]]$Names)

    # Stealers sort what they take into files named after it.
    $map = @(
        @('passwords', '(?i)^(.*[ _-])?(passwords?|logins?)([ _-].*)?\.(txt|json|csv|log)$'),
        @('cookies', '(?i)^(.*[ _-])?cookies?([ _-].*)?\.(txt|json|csv|log)$'),
        @('account tokens', '(?i)^(.*[ _-])?tokens?([ _-].*)?\.(txt|json|csv|log)$'),
        @('autofill data', '(?i)^(.*[ _-])?auto[ _-]?fills?([ _-].*)?\.(txt|json|csv|log)$'),
        @('cards', '(?i)^(.*[ _-])?(credit[ _-]?)?cards?([ _-].*)?\.(txt|json|csv|log)$'),
        @('history', '(?i)^(.*[ _-])?history([ _-].*)?\.(txt|json|csv|log)$')
    )
    foreach ($entry in $map) {
        foreach ($name in $Names) {
            if ($name -match $entry[1]) { $entry[0]; break }
        }
    }
}

function Get-ArchiveNames {
    param([string]$Path, [switch]$Full)

    # Names only. Nothing is unpacked.
    try {
        Add-Type -AssemblyName System.IO.Compression -ErrorAction Stop
        $stream = [IO.File]::Open($Path, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::ReadWrite)
        try {
            $zip = New-Object IO.Compression.ZipArchive($stream, [IO.Compression.ZipArchiveMode]::Read)
            try {
                $names = New-Object System.Collections.Generic.List[string]
                foreach ($entry in $zip.Entries) {
                    if ($names.Count -ge 4000) { break }
                    if ($Full) { $names.Add($entry.FullName.Replace('\', '/')) } else { $names.Add($entry.Name) }
                }
                return $names.ToArray()
            } finally { $zip.Dispose() }
        } finally { $stream.Dispose() }
    } catch { return @() }
}

function Test-StolenData {
    param(
        [string]$Temp = $env:TEMP,
        [string]$LocalAppData = $env:LOCALAPPDATA,
        [string]$AppData = $env:APPDATA,
        [string]$UserProfile = $env:USERPROFILE,
        [string]$UserName = $env:USERNAME
    )

    Start-Check 'Stolen data left behind'

    $bases = @{ Temp = $Temp; LocalAppData = $LocalAppData; AppData = $AppData; UserProfile = $UserProfile }
    foreach ($item in $script:StealerLeftovers) {
        $base = $bases[$item[0]]
        if (-not $base) { continue }
        $paths = @(Join-Path $base $item[1])
        if ($item[1].Contains('*')) {
            $paths = @(Get-ChildItem -LiteralPath $base -File -Force -Filter $item[1] -ErrorAction SilentlyContinue | ForEach-Object { $_.FullName })
        }
        foreach ($path in $paths) {
            if ((Test-QuietPath $path) -or -not (Test-Path -LiteralPath $path)) { continue }
            if ($item.Count -gt 3) {
                $proof = @($item[3] | Where-Object { Test-Path -LiteralPath (Join-Path $path $_) })
                if ($proof.Count -eq 0) { continue }
            }
            Add-Finding -Rule 'STEALER-LEFTOVER' -Severity High -Category File `
                -Title 'Work files of a Discord stealer' -Target $path -Detail $item[2]
        }
    }

    $advice = 'It shows what was taken. Read it in the quarantine folder, change those passwords, then delete the folder.'
    foreach ($folder in @(@($Temp, $LocalAppData, $AppData, $UserProfile) | Where-Object { $_ } | Select-Object -Unique)) {
        foreach ($zip in @(Get-ChildItem -LiteralPath $folder -File -Force -Filter '*.zip' -ErrorAction SilentlyContinue)) {
            if (Test-QuietPath $zip.FullName) { continue }
            $vault = ($UserName -and $zip.Name -ieq ($UserName + '_vault.zip'))
            $taken = @()
            if ($zip.Length -le 200MB) { $taken = @(Get-LootCategories -Names @(Get-ArchiveNames -Path $zip.FullName)) }
            Add-LootFinding -Path $zip.FullName -Taken $taken -Known:$vault -Advice $advice
        }
    }

    if ($Temp -and (Test-Path -LiteralPath $Temp)) {
        $groups = @{}
        $prefix = $Temp.TrimEnd('\').Length + 1
        $files = @(Get-ChildItem -LiteralPath $Temp -File -Force -Recurse -Depth 3 -ErrorAction SilentlyContinue |
            Where-Object { @('.txt', '.json', '.csv', '.log') -contains $_.Extension -and $_.DirectoryName.Length -gt $prefix })
        foreach ($file in $files) {
            $top = $file.FullName.Substring($prefix).Split('\')[0]
            if (-not $groups.ContainsKey($top)) { $groups[$top] = New-Object System.Collections.Generic.List[string] }
            $groups[$top].Add($file.Name)
        }
        foreach ($top in $groups.Keys) {
            $path = Join-Path $Temp $top
            if (Test-QuietPath $path) { continue }
            Add-LootFinding -Path $path -Taken @(Get-LootCategories -Names $groups[$top].ToArray()) -Advice $advice
        }
    }

    Stop-Check
}

function Add-LootFinding {
    param([string]$Path, [string[]]$Taken = @(), [switch]$Known, [string]$Advice)

    $Taken = @($Taken | Where-Object { $_ })
    $secrets = @($Taken | Where-Object { @('passwords', 'cookies', 'account tokens') -contains $_ }).Count
    $list = $Taken -join ', '
    if ($Known) {
        if (-not $list) { $list = 'browser data' }
        Add-Finding -Rule 'STOLEN-DATA' -Severity High -Category File -Title 'Stolen data waiting on this PC' -Target $Path `
            -Detail ('VVS Stealer packs browser data under this name ({0}). {1}' -f $list, $Advice)
    } elseif ($Taken.Count -ge 4 -and $secrets -ge 2) {
        Add-Finding -Rule 'STOLEN-DATA' -Severity High -Category File -Title 'Stolen data waiting on this PC' -Target $Path `
            -Detail ('sorted the way stealers do it: {0}. {1}' -f $list, $Advice)
    } elseif ($Taken.Count -eq 3 -and $secrets -ge 2) {
        Add-Finding -Rule 'STOLEN-DATA' -Severity Medium -Category File -Title 'Files that look like stolen data' -Target $Path `
            -Detail ('contains {0}. Say no if you exported this yourself.' -f $list)
    }
}

function Find-FileText {
    param([string]$Path, [string[]]$Needles)

    # Reads piece by piece, because a wallet archive can be 300 MB.
    $found = New-Object System.Collections.Generic.List[string]
    try {
        $stream = [IO.File]::Open($Path, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::ReadWrite)
        try {
            $encoding = [Text.Encoding]::GetEncoding(28591)
            $buffer = New-Object byte[] 8MB
            $tail = ''
            while (($read = $stream.Read($buffer, 0, $buffer.Length)) -gt 0) {
                $text = $tail + $encoding.GetString($buffer, 0, $read)
                foreach ($needle in $Needles) {
                    if (-not $found.Contains($needle) -and $text.IndexOf($needle, [StringComparison]::Ordinal) -ge 0) { $found.Add($needle) }
                }
                $tail = $text.Substring([Math]::Max(0, $text.Length - 256))
            }
        } finally { $stream.Dispose() }
    } catch { }
    return $found.ToArray()
}

function Get-AsarHeaderHash {
    param([string]$Path)

    # Electron identifies an archive by the SHA-256 of its index.
    try {
        $stream = [IO.File]::Open($Path, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::ReadWrite)
        try {
            $head = New-Object byte[] 16
            if ($stream.Read($head, 0, 16) -ne 16 -or [BitConverter]::ToUInt32($head, 0) -ne 4) { return '' }
            $size = [BitConverter]::ToUInt32($head, 12)
            if ($size -lt 2 -or $size -gt 64MB) { return '' }
            $json = New-Object byte[] $size
            $done = 0
            while ($done -lt $size) {
                $read = $stream.Read($json, $done, [int]$size - $done)
                if ($read -le 0) { return '' }
                $done += $read
            }
            $sha = [Security.Cryptography.SHA256]::Create()
            try { return ([BitConverter]::ToString($sha.ComputeHash($json)) -replace '-', '') } finally { $sha.Dispose() }
        } finally { $stream.Dispose() }
    } catch { return '' }
}

function Get-BuiltInAsarHash {
    param([string]$Program)

    # Many Electron programs carry the hash of the app.asar they were built
    # with in their resources. Empty means this one does not.
    try {
        $stream = [IO.File]::Open($Program, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::ReadWrite)
        try {
            $head = New-Object byte[] 4096
            if ($stream.Read($head, 0, 4096) -lt 512 -or $head[0] -ne 0x4D -or $head[1] -ne 0x5A) { return '' }
            $pe = [BitConverter]::ToInt32($head, 0x3C)
            if ($pe -le 0 -or $pe -gt 2048) { return '' }
            $table = $pe + 24 + [BitConverter]::ToUInt16($head, $pe + 20)
            for ($index = 0; $index -lt [BitConverter]::ToUInt16($head, $pe + 6); $index++) {
                $entry = $table + 40 * $index
                if ($entry + 40 -gt 4096) { return '' }
                if ([Text.Encoding]::ASCII.GetString($head, $entry, 5) -cne '.rsrc') { continue }
                $size = [BitConverter]::ToUInt32($head, $entry + 16)
                if ($size -eq 0 -or $size -gt 64MB) { return '' }
                [void]$stream.Seek([BitConverter]::ToUInt32($head, $entry + 20), [IO.SeekOrigin]::Begin)
                $bytes = New-Object byte[] $size
                $done = 0
                while ($done -lt $size -and ($read = $stream.Read($bytes, $done, [int]$size - $done)) -gt 0) { $done += $read }
                $text = [Text.Encoding]::GetEncoding(28591).GetString($bytes, 0, $done)
                if ($text -match '"file":"resources[\\/]+app\.asar","alg":"SHA256","value":"([0-9a-fA-F]{64})"') { return $Matches[1].ToUpperInvariant() }
                return ''
            }
        } finally { $stream.Dispose() }
    } catch { }
    return ''
}

function Get-WalletLicenceVerdict {
    param([string]$Text)

    # The changed wallet reads its orders from this file. The addresses are
    # not repeated here, because a webhook address is a working key.
    if (-not $Text) { return '' }
    if ($Text -match '(?i)discord(app)?\.com/api/(v\d+/)?webhooks/') { return 'holds the address of a Discord webhook' }
    if ($Text -match '(?i)api\.telegram\.org/bot') { return 'holds the address of a Telegram bot' }
    if ($Text.Trim() -match '^[A-Za-z0-9_-]{6,80}$') { return 'was replaced by a tracking number' }
    return ''
}

function Test-WalletInstall {
    param([string]$Folder, [object[]]$Wallet)

    $name = $Wallet[0]
    $archive = Join-Path $Folder 'resources\app.asar'
    $start = Join-Path $Folder 'resources\app'
    if (-not (Test-Path -LiteralPath $archive) -and -not (Test-Path -LiteralPath $start)) { return }
    $after = ('Do not open {0} on this PC again and do not type the recovery phrase here. Your wallet data stays where it is. ' +
        'Make a new wallet with a new phrase on a clean device and move the funds there. Get a clean copy only from {1}.') -f $name, $Wallet[3]

    $licence = Join-Path $Folder $Wallet[2]
    $orders = ''
    if (Test-Path -LiteralPath $licence) { $orders = Get-WalletLicenceVerdict -Text (Get-TextHead -Path $licence) }
    if ($orders) {
        Add-Finding -Rule 'WALLET-ORDERS' -Severity High -Category Wallet `
            -Title ('{0} was changed to steal your recovery phrase' -f $name) -Target $licence `
            -Detail ('the licence file {0}. The changed wallet reads it to know where to send the phrase. {1}' -f $orders, $after) `
            -Data @{ Paths = @($licence, $archive) }
    }

    if (Test-Path -LiteralPath $archive) {
        $reasons = New-Object System.Collections.Generic.List[string]
        foreach ($needle in @(Find-FileText -Path $archive -Needles @($script:WalletNeedles | ForEach-Object { $_[0] }))) {
            $why = @($script:WalletNeedles | Where-Object { $_[0] -ceq $needle })[0][1]
            if (-not $reasons.Contains($why)) { $reasons.Add($why) }
        }
        if ($reasons.Count -gt 0) {
            Add-Finding -Rule 'WALLET-ARCHIVE' -Severity High -Category Wallet `
                -Title ('{0} contains code that steals your recovery phrase' -f $name) -Target $archive `
                -Detail ('{0}. {1}' -f ($reasons -join '; '), $after) -Sha256 (Get-FileSha256 $archive)
        } elseif (-not $orders) {
            $program = @(Get-ChildItem -LiteralPath $Folder -File -Filter '*.exe' -ErrorAction SilentlyContinue | Sort-Object Length -Descending) | Select-Object -First 1
            $expected = ''
            if ($program) { $expected = Get-BuiltInAsarHash $program.FullName }
            $actual = Get-AsarHeaderHash $archive
            if ($expected -and $actual -and $expected -ne $actual) {
                Add-Finding -Rule 'WALLET-ARCHIVE' -Severity Medium -Category Wallet `
                    -Title ('{0} is not the program it was built as' -f $name) -Target $archive `
                    -Detail ('app.asar does not match the checksum inside the program. Stealers swap this file; a broken update can do it too. {0}' -f $after) `
                    -Sha256 (Get-FileSha256 $archive)
            }
        }
    }

    if (Test-Path -LiteralPath $start -PathType Container) {
        $hits = @()
        foreach ($file in @(Get-ChildItem -LiteralPath $start -File -Filter '*.js' -ErrorAction SilentlyContinue | Select-Object -First 20)) {
            $hits += @(Get-DiscordMarkerHits -Text (Get-TextHead -Path $file.FullName -Bytes 2MB))
        }
        $severity = 'Medium'
        $detail = 'the wallet is delivered with app.asar only, and this folder starts before it'
        if ($hits.Count -gt 0) { $severity = 'High'; $detail += ': ' + (($hits | Select-Object -Unique -First 3) -join '; ') }
        Add-Finding -Rule 'WALLET-START' -Severity $severity -Category Wallet `
            -Title ('Extra start folder in {0}' -f $name) -Target $start -Detail ('{0}. {1}' -f $detail, $after)
    }

    foreach ($file in @(Get-ChildItem -LiteralPath $Folder -File -Filter '*.dll' -ErrorAction SilentlyContinue)) {
        if ($script:DiscordSideloadNames -notcontains $file.Name.ToLowerInvariant() -or (Test-IsSigned $file.FullName)) { continue }
        Add-Finding -Rule 'WALLET-DLL' -Severity High -Category Wallet `
            -Title ('System DLL name inside the {0} folder' -f $name) -Target $file.FullName `
            -Detail ('{0} belongs to Windows. A copy here is loaded into the wallet. {1}' -f $file.Name, $after) -Sha256 (Get-FileSha256 $file.FullName)
    }
}

function Test-WalletApps {
    param([string]$LocalAppData = $env:LOCALAPPDATA)

    Start-Check 'Crypto wallet programs'

    foreach ($wallet in $script:WalletApps) {
        if (-not $LocalAppData) { continue }
        $root = Join-Path $LocalAppData $wallet[1]
        if (-not (Test-Path -LiteralPath $root) -or (Test-QuietPath $root)) { continue }
        $folders = @($root) + @(Get-ChildItem -LiteralPath $root -Directory -Filter 'app-*' -ErrorAction SilentlyContinue | ForEach-Object { $_.FullName })
        foreach ($folder in $folders) { Test-WalletInstall -Folder $folder -Wallet $wallet }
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

#region fake game

function Get-SignerCompany {
    param([string]$Path)
    if ((Get-SignerClaim $Path).Subject -match 'O=(?:"([^"]+)"|([^,]+))') { return ([string]$Matches[1] + [string]$Matches[2]).Trim() }
    return ''
}

function Test-IsInstalled {
    param([string]$Folder)

    # A program somebody installed is listed under Installed apps.
    if ($null -eq $script:InstalledPlaces) {
        $script:InstalledPlaces = @(foreach ($root in @('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall',
                    'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall', 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall')) {
                foreach ($key in @(Get-ChildItem -LiteralPath $root -ErrorAction SilentlyContinue)) {
                    foreach ($name in @('InstallLocation', 'DisplayIcon', 'UninstallString')) {
                        $value = [string]$key.GetValue($name)
                        if ($value) { $value.ToLowerInvariant() }
                    }
                }
            })
    }
    $wanted = $Folder.TrimEnd('\').ToLowerInvariant()
    foreach ($place in $script:InstalledPlaces) {
        $at = $place.IndexOf($wanted, [StringComparison]::Ordinal)
        if ($at -lt 0) { continue }
        $rest = $place.Substring($at + $wanted.Length)
        if (-not $rest -or $rest[0] -eq '\' -or $rest[0] -eq '"') { return $true }
    }
    return $false
}

function Get-SignatureState {
    param([string]$Path)
    try { return [string](Get-AuthenticodeSignature -LiteralPath $Path -ErrorAction Stop).Status } catch { return '' }
}

function Get-ProgramPlace {
    param([string]$Program)

    # Only a program in a folder of its own, right under one of these.
    if ($Program -match '(?i)^[a-z]:\\(programdata|users\\public)\\[^\\]+\\[^\\]+\.exe$') { return 'Shared' }
    if ($Program -match '(?i)^[a-z]:\\users\\[^\\]+\\appdata\\(local|roaming)\\(?!temp\\)[^\\]+\\[^\\]+\.exe$') { return 'User' }
    return ''
}

function Get-BorrowedVerdict {
    param([string]$Program)

    # Loaders bring a signed program of another company and change one DLL
    # beside it. The program is real, so only the company it keeps gives it away.
    $verdict = [pscustomobject]@{ High = $false; Reason = ''; Folder = '' }
    $place = Get-ProgramPlace $Program
    if (-not $place -or -not (Test-Path -LiteralPath $Program -PathType Leaf) -or -not (Test-IsSigned $Program)) { return $verdict }
    if (Test-IsInstalled (Split-Path -Parent $Program)) { return $verdict }

    $folder = Split-Path -Parent $Program
    $loose = @()
    foreach ($file in @(Get-ChildItem -LiteralPath $folder -File -Force -Filter '*.dll' -ErrorAction SilentlyContinue | Select-Object -First 60)) {
        $state = Get-SignatureState $file.FullName
        if ($state -eq 'HashMismatch') {
            $verdict.High = ($place -eq 'Shared')
            $verdict.Folder = $folder
            $verdict.Reason = '{0} was changed after its maker signed it, and this program loads it' -f $file.Name
            return $verdict
        }
        if ($state -eq 'NotSigned') { $loose += $file.Name }
    }
    if ($place -eq 'Shared' -and $loose.Count -gt 0) {
        $verdict.Folder = $folder
        $verdict.High = @($script:Findings | Where-Object { $_.Rule -eq 'GAME-KIT' }).Count -gt 0
        $verdict.Reason = 'a signed program that nobody installed, beside the unsigned {0}' -f $loose[0]
    }
    return $verdict
}

function Get-GameKitDetail {
    param([string]$Folder)

    $files = @(Get-ChildItem -LiteralPath $Folder -File -Force -Recurse -Depth 2 -ErrorAction SilentlyContinue)
    if ($files.Count -eq 0) { return 'The folder is empty, so something already took the malware out. It was here, and what starts it can still be there.' }
    $detail = 'The name copies a Windows term, but Windows has no such folder.'
    $program = @($files | Where-Object { $_.Extension -ieq '.exe' }) | Select-Object -First 1
    $library = @($files | Where-Object { $_.Extension -ieq '.dll' -and -not (Test-IsSigned $_.FullName) }) | Select-Object -First 1
    $company = ''
    if ($program) { $company = Get-SignerCompany $program.FullName }
    if ($company -and $library) { $detail += ' {0} is a real program of {1}. The malware uses it to load {2}.' -f $program.Name, $company, $library.Name }
    elseif ($program) { $detail += ' It starts {0}.' -f $program.Name }
    elseif ($library) { $detail += ' It holds {0}.' -f $library.Name }
    return $detail
}

function Get-ProjectVerdict {
    param([string]$Text)

    # MSBuild runs code that is written into a project file. A normal project
    # does not carry a finished program as text and load it from memory.
    $score = 0
    $reasons = @()
    if ($Text -match '(?i)MSBUILDENABLEALLPROPERTYFUNCTIONS') { $score += 2; $reasons += 'switches off a safety limit of MSBuild' }
    if ($Text -match '(?i)msbuild(\.exe)?"?\s+"?%~dp0') { $score += 1; $reasons += 'starts MSBuild on a file beside it' }
    if ($Text -match '(?i)AppDomain\]?(::|\.)CurrentDomain\.Load|Reflection\.Assembly\]::Load|Assembly\.Load\(') { $score += 2; $reasons += 'loads a program from memory' }
    if ($Text -match '[0-9A-Fa-f]{4000}|[A-Za-z0-9+/]{6000}') { $score += 2; $reasons += 'carries a program as text' }
    if ($Text -match '(?i)<UsingTask[^>]+CodeTaskFactory' -and
        $Text -match '(?i)VirtualAlloc|CreateThread|GetDelegateForFunctionPointer|DownloadData|DownloadString|Marshal\.Copy') { $score += 3; $reasons += 'runs hidden code while it builds' }
    if ($score -lt 3) { return '' }
    return ($reasons -join ', ')
}

function Test-GameProjects {
    param([object[]]$Places)

    $groups = @{}
    foreach ($place in $Places) {
        if (-not $place.Path -or -not (Test-Path -LiteralPath $place.Path)) { continue }
        $prefix = $place.Path.TrimEnd('\').Length + 1
        $files = @(Get-ChildItem -LiteralPath $place.Path -File -Force -Recurse -Depth $place.Depth -ErrorAction SilentlyContinue |
            Where-Object { $_.Length -gt 0 -and $_.Length -le 60MB -and $_.Name -match '(?i)\.(csproj|vbproj|proj|props|targets|csproj\.user|bat|cmd|oyb)$' })
        foreach ($file in $files) {
            if (Test-QuietPath $file.FullName) { continue }
            # In a temporary folder everything under the first folder is one
            # thing. Elsewhere only the folder that holds the project is.
            $target = $file.DirectoryName
            if ($place.Whole -and $target.Length -gt $prefix) { $target = Join-Path $place.Path $file.FullName.Substring($prefix).Split('\')[0] }
            if ($target.Length -lt $prefix) { $target = $file.FullName }
            if (-not $groups.ContainsKey($target)) { $groups[$target] = New-Object System.Collections.Generic.List[object] }
            $groups[$target].Add($file)
        }
    }
    foreach ($target in @($groups.Keys | Sort-Object)) {
        # The program is cut into pieces over several files, so read them together.
        if (@($groups[$target] | Where-Object { $_.Name -match '(?i)proj$|\.targets$|\.(bat|cmd|oyb)$' }).Count -eq 0) { continue }
        $text = New-Object Text.StringBuilder
        foreach ($file in @($groups[$target] | Select-Object -First 40)) { [void]$text.AppendLine((Get-TextHead -Path $file.FullName -Bytes 3MB)) }
        $why = Get-ProjectVerdict -Text $text.ToString()
        if (-not $why) { continue }
        Add-Finding -Rule 'GAME-PROJECT' -Severity High -Category File `
            -Title 'Hidden build project that starts the malware' -Target $target `
            -Detail ('The fake game makes MSBuild, a Microsoft program, do the work. This project {0}.' -f $why)
    }
}

function Get-FakeGameReason {
    param([string[]]$Names)

    # Paths inside a folder or a zip, with forward slashes. Real Ren'Py games
    # keep their files in "game" and have none of these.
    $misspelt = $false
    $archive = $false
    foreach ($name in $Names) {
        if ($name -match '(?i)(^|/)data/python-packages/sys_config(/|$)') { return 'it checks whether somebody is analysing it before it shows its real side' }
        if ($name -match '(?i)(^|/)data/libwin32\.rpa$') { return 'the malware sits in the game file libwin32.rpa' }
        if ($name -match '(?i)(^|/)__init\.py__$') { return 'it carries the start script of the RenEngine loader' }
        if ($name -match '(?i)(^|/)(setup-)?instaler\.exe$') { $misspelt = $true }
        if ($name -match '(?i)(^|/)archive\.rpa$') { $archive = $true }
    }
    if ($misspelt -and $archive) { return 'an "Instaler" with the malware in the game file archive.rpa' }
    return ''
}

function Test-IsLoaderKey {
    param([string]$Path)

    # RenEngine keeps its orders in a small .key file: Base64 around JSON.
    $text = (Get-TextHead -Path $Path -Bytes 8192).Trim()
    if ($text.Length -lt 24 -or $text -notmatch '^[A-Za-z0-9+/=\s]+$') { return $false }
    try { $plain = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($text)) } catch { return $false }
    return ($plain -match '"exec_file"' -and $plain -match '"(password|filename|final_zip_name)"')
}

function Find-GameParts {
    param([string]$Top, [int]$Depth = 4, [int]$Limit = 8000)

    # Asks Windows for the few names that matter, folder by folder. Walking
    # through every file of a full Desktop would take far too long.
    $queue = New-Object 'System.Collections.Generic.Queue[object]'
    $queue.Enqueue(@($Top, 0))
    $count = 0
    while ($queue.Count -gt 0 -and $count -lt $Limit) {
        $folder, $level = $queue.Dequeue()
        $count++
        try {
            foreach ($pattern in @('*.zip', '*.rpa', '*.key', '__init.py__')) {
                foreach ($path in [IO.Directory]::GetFiles($folder, $pattern)) {
                    if ($pattern -ne '*.rpa' -or $path -match '(?i)\\(libwin32|archive)\.rpa$') { $path }
                }
            }
            $marker = [IO.Path]::Combine($folder, 'data\python-packages\sys_config')
            if ([IO.Directory]::Exists($marker)) { $marker }
            if ($level -ge $Depth) { continue }
            foreach ($child in ([IO.DirectoryInfo]$folder).GetDirectories()) {
                if (($child.Attributes -band [IO.FileAttributes]::ReparsePoint) -and (Test-IsLink (Get-Item -LiteralPath $child.FullName -Force))) { continue }
                if (@('node_modules', '.git', '__pycache__', 'site-packages', '$RECYCLE.BIN') -contains $child.Name) { continue }
                $queue.Enqueue(@($child.FullName, ($level + 1)))
            }
        } catch { }
    }
}

function Get-GameRoot {
    param([string]$Path, [string]$Top)

    # The folder of the game holds "data" or "game" and the program to start.
    # Never higher than that: people unpack things beside their own files.
    $folder = Split-Path -Parent $Path
    if ($Path -match '(?i)^(.+?)\\data\\(python-packages\\sys_config$|libwin32\.rpa$)') { $folder = $Matches[1] }
    else {
        foreach ($candidate in @($folder, (Split-Path -Parent $folder))) {
            if ($candidate.Length -lt $Top.Length) { break }
            if (@(Get-ChildItem -LiteralPath $candidate -File -Force -Filter '*.exe' -ErrorAction SilentlyContinue).Count -gt 0) { $folder = $candidate; break }
        }
    }
    if ($folder.Length -lt $Top.Length) { return $Top }
    return $folder
}

function Test-FakeGames {
    param([string[]]$Folders)

    $seen = @{}
    foreach ($folder in $Folders) {
        if (-not $folder -or -not (Test-Path -LiteralPath $folder)) { continue }
        $top = $folder.TrimEnd('\')
        foreach ($path in @(Find-GameParts -Top $top)) {
            $item = Get-Item -LiteralPath $path -Force -ErrorAction SilentlyContinue
            if (-not $item -or (Test-QuietPath $item.FullName) -or (Test-CloudOnlyFile $item)) { continue }

            if ($item.Extension -ieq '.zip' -and -not $item.PSIsContainer) {
                if ($item.Length -gt 6GB) { continue }
                $why = Get-FakeGameReason -Names @(Get-ArchiveNames -Path $item.FullName -Full)
                if ($why) {
                    $source = Get-DownloadSource $item.FullName
                    if ($source) { $why += '. It was downloaded from ' + $source }
                    Add-Finding -Rule 'FAKE-GAME' -Severity High -Category File -Title 'The fake game that brings the malware' `
                        -Target $item.FullName -Detail ('Not a game: ' + $why + '. Do not open it again.')
                }
                continue
            }

            $root = Get-GameRoot -Path $item.FullName -Top $top
            if ($seen.ContainsKey($root)) { continue }
            $names = @($item.FullName.Substring($top.Length).Replace('\', '/'))
            $names += @(Get-ChildItem -LiteralPath $root -File -Force -Filter '*.exe' -ErrorAction SilentlyContinue | ForEach-Object { $_.Name })
            $why = Get-FakeGameReason -Names $names
            if (-not $why -and $item.Extension -ieq '.key' -and -not $item.PSIsContainer -and (Test-IsLoaderKey $item.FullName)) { $why = 'it carries the orders of the RenEngine loader' }
            if (-not $why) { continue }
            $seen[$root] = $true

            # Unpacked straight into Downloads: take its parts, not the folder.
            $paths = @($root)
            if (-not (Test-SafeToMove $root)) {
                $part = $item.FullName.Substring($root.TrimEnd('\').Length + 1).Split('\')[0]
                $paths = @(Join-Path $root $part)
                $paths += @(Get-ChildItem -LiteralPath $root -File -Force -Filter '*.exe' -ErrorAction SilentlyContinue |
                    Where-Object { $_.Name -match '(?i)^(setup|(setup-)?instal+er)\.exe$' } | ForEach-Object { $_.FullName })
            }
            Add-Finding -Rule 'FAKE-GAME' -Severity High -Category File -Title 'The fake game that brings the malware' `
                -Target $paths[0] -Detail ('Not a game: ' + $why + '. Do not open it again.') -Data @{ Paths = $paths }
        }
    }
}

function Test-GameLoader {
    param(
        [string]$ProgramData = $env:ProgramData,
        [string]$AppData = $env:APPDATA,
        [string]$LocalAppData = $env:LOCALAPPDATA,
        [string]$Public = $env:PUBLIC,
        [string]$Temp = $env:TEMP,
        [string[]]$Downloads = $null
    )

    Start-Check 'Fake game and what it leaves behind'

    # 1. The folder the malware lives in.
    $born = $null
    foreach ($base in @(@($ProgramData, $LocalAppData, $AppData, $Public, $Temp) | Where-Object { $_ } | Select-Object -Unique)) {
        $folder = Join-Path $base $script:GameKitFolder
        if ((Test-QuietPath $folder) -or -not (Test-Path -LiteralPath $folder -PathType Container)) { continue }
        try { $born = (Get-Item -LiteralPath $folder -Force -ErrorAction Stop).CreationTime } catch { }
        Add-Finding -Rule 'GAME-KIT' -Severity High -Category File -Title 'The malware of the fake game' `
            -Target $folder -Detail (Get-GameKitDetail $folder)
    }

    # 2. Its working copies: one name, once in ProgramData and once in
    # AppData, made in the same minutes.
    if ($ProgramData -and $AppData -and (Test-Path -LiteralPath $ProgramData)) {
        foreach ($folder in @(Get-ChildItem -LiteralPath $ProgramData -Directory -Force -ErrorAction SilentlyContinue)) {
            $twin = Join-Path $AppData $folder.Name
            if ($folder.Name -ieq $script:GameKitFolder -or -not (Test-Path -LiteralPath $twin -PathType Container)) { continue }
            $data = @{ Paths = @($folder.FullName, $twin) }
            $severity = 'High'
            $detail = 'HijackLoader, the second stage of the fake games, works from two folders with this name.'
            if ($script:GameTwins -notcontains $folder.Name) {
                if (-not $born) { continue }
                $made = (Get-Item -LiteralPath $twin -Force).CreationTime
                $gap = [Math]::Max([Math]::Abs(($folder.CreationTime - $born).TotalMinutes), [Math]::Abs(($made - $born).TotalMinutes))
                if ($gap -gt 5) { continue }
                $detail = 'Two folders with this name appeared within minutes of the malware, here and in AppData.'
                if ($gap -gt 2 -or (Test-IsInstalled $folder.FullName) -or (Test-IsInstalled $twin)) { $severity = 'Medium' }
            }
            Add-Finding -Rule 'GAME-TWIN' -Severity $severity -Category File -Title 'Working folders of the malware' `
                -Target $folder.FullName -Detail $detail -Data $data
        }
    }
    if ($Public) {
        $folder = Join-Path $Public '.ff_tmp'
        if (Test-Path -LiteralPath $folder -PathType Container) {
            $severity = 'Medium'
            if ($born -and [Math]::Abs(((Get-Item -LiteralPath $folder -Force).CreationTime - $born).TotalMinutes) -le 5) { $severity = 'High' }
            Add-Finding -Rule 'GAME-LEFTOVER' -Severity $severity -Category File -Title 'Hidden work folder in the public profile' `
                -Target $folder -Detail 'Seen on a PC with the fake game, made in the same minute as the malware.'
        }
    }

    # 3. The program that puts it back.
    $spots = @()
    if ($Temp -and (Test-Path -LiteralPath $Temp)) {
        $spots = @($Temp) + @(Get-ChildItem -LiteralPath $Temp -Directory -Force -ErrorAction SilentlyContinue |
            Where-Object { $_.Name -cmatch '^[A-Za-z0-9]{16}$' } | ForEach-Object { $_.FullName })
    }
    foreach ($spot in ($spots + @($ProgramData, $AppData, $LocalAppData, $Public) | Where-Object { $_ })) {
        foreach ($file in @(Get-ChildItem -LiteralPath $spot -File -Force -ErrorAction SilentlyContinue | Where-Object { $_.Name -match $script:GameDropper })) {
            if (Test-QuietPath $file.FullName) { continue }
            $named = ($file.Name -like 'goat_aisle_*')
            # Two words and a number are only a sign inside a random folder.
            if (-not $named -and ($spot -eq $Temp -or $spots -notcontains $spot -or (Test-IsSigned $file.FullName))) { continue }
            $severity = 'Medium'
            if ($named -or $born) { $severity = 'High' }
            Add-Finding -Rule 'GAME-DROPPER' -Severity $severity -Category File -Title 'Program that puts the malware back' `
                -Target $file.FullName -Detail 'The fake game keeps a copy with a random name in a temporary folder. Deleting only the malware brings it back.' `
                -Sha256 (Get-FileSha256 $file.FullName)
        }
    }

    # 4. The build project MSBuild is told to run.
    Test-GameProjects -Places @(
        @{ Path = $Temp; Depth = 3; Whole = $true },
        @{ Path = $ProgramData; Depth = 2; Whole = $false },
        @{ Path = $AppData; Depth = 2; Whole = $false },
        @{ Path = $LocalAppData; Depth = 1; Whole = $false },
        @{ Path = $Public; Depth = 2; Whole = $false }
    )

    # 5. The download itself.
    if ($null -eq $Downloads) { $Downloads = @(Get-DownloadFolders) }
    Test-FakeGames -Folders $Downloads

    Stop-Check
}

function Get-DownloadFolders {
    $folders = @()
    if ($env:USERPROFILE) { $folders += (Join-Path $env:USERPROFILE 'Downloads') }
    try { $folders += [string](Get-Item -LiteralPath 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders' -ErrorAction Stop).GetValue('{374DE290-123F-4565-9164-39C4925E467B}') } catch { }
    $folders += Get-UserFolder 'Desktop'
    foreach ($drive in @(Get-PSDrive -PSProvider FileSystem -ErrorAction SilentlyContinue)) {
        if ($drive.Root -match '^[A-Za-z]:\\$') { foreach ($name in @('Downloads', 'Download', 'Games')) { $folders += (Join-Path $drive.Root $name) } }
    }
    return @($folders | Where-Object { $_ -and (Test-Path -LiteralPath $_ -PathType Container) } | ForEach-Object { $_.TrimEnd('\') } | Sort-Object -Unique)
}

function Get-DownloadSource {
    param([string]$Path)

    # Windows notes where a download came from. Only the name of the site is
    # used, because the full address can hold private keys.
    $text = ''
    try { $text = (Get-Content -LiteralPath $Path -Stream 'Zone.Identifier' -ErrorAction Stop) -join "`n" } catch { return '' }
    foreach ($key in @('ReferrerUrl', 'HostUrl')) {
        if ($text -match ('(?im)^' + $key + '=(https?://\S+)')) {
            try { $site = ([Uri]$Matches[1]).Host } catch { continue }
            if ($site) { return $site }
        }
    }
    return ''
}

function Get-InfectionStart {
    # The oldest confirmed file of the malware. Files of Discord and of a
    # wallet are left out: those were there before it.
    $first = $null
    foreach ($finding in $script:Findings) {
        if ($finding.Category -ne 'File' -or $finding.Severity -ne 'High' -or (Get-FindingTier $finding) -ne 'Fix') { continue }
        if ($finding.Rule -match '^(DISCORD-|WALLET-|FAKE-GAME|EDGE-)' -or -not (Test-Path -LiteralPath $finding.Target)) { continue }
        $made = (Get-Item -LiteralPath $finding.Target -Force -ErrorAction SilentlyContinue).CreationTime
        if ($made -and $made.Year -gt 2015 -and (-not $first -or $made -lt $first)) { $first = $made }
    }
    return $first
}

function Get-DateText {
    param([datetime]$Date, [switch]$Time)
    $format = 'd MMMM yyyy'
    if ($Time) { $format = 'd MMMM yyyy, HH:mm' }
    return $Date.ToString($format, [Globalization.CultureInfo]::InvariantCulture)
}

function Test-Origin {
    param([string[]]$Folders = $null, [int]$Hours = 6, [string]$GameData = $null)

    # Runs after the other checks, because it starts from what they found.
    Start-Check 'How it got in'
    $script:InfectionStart = Get-InfectionStart
    if ($script:InfectionStart) {
        if ($null -eq $Folders) { $Folders = @(Get-DownloadFolders) }
        $start = $script:InfectionStart
        $near = @(foreach ($folder in $Folders) {
                Get-ChildItem -LiteralPath $folder -File -Force -Recurse -Depth 1 -ErrorAction SilentlyContinue | Where-Object {
                    $_.Extension -match '(?i)^\.(zip|rar|7z|iso|img|exe|msi|scr|bat|cmd|ps1|js|vbs|hta|lnk|jar|vsix)$' -and
                    $_.CreationTime -le $start.AddMinutes(1) -and $_.CreationTime -ge $start.AddHours(-$Hours)
                }
            })
        foreach ($file in @($near | Sort-Object CreationTime -Descending | Select-Object -First 3)) {
            if (Test-QuietPath $file.FullName) { continue }
            $minutes = [int][Math]::Max(0, ($start - $file.CreationTime).TotalMinutes)
            $when = 'in the same minute as the malware'
            if ($minutes -ge 90) { $when = '{0} hours before the malware' -f [int][Math]::Round($minutes / 60) }
            elseif ($minutes -gt 1) { $when = '{0} minutes before the malware' -f $minutes }
            elseif ($minutes -eq 1) { $when = 'one minute before the malware' }
            $source = Get-DownloadSource $file.FullName
            if ($source) { $when += ', from ' + $source }
            Add-Finding -Rule 'ORIGIN-DOWNLOAD' -Severity Medium -Category File -Title 'Downloaded shortly before the infection' `
                -Target $file.FullName -Detail ('It arrived {0}. If you opened it, it probably brought the malware.' -f $when)
        }

        # Ren'Py writes a folder here when a game starts for the first time.
        if (-not $GameData -and $env:APPDATA) { $GameData = Join-Path $env:APPDATA 'RenPy' }
        if ($GameData -and (Test-Path -LiteralPath $GameData -PathType Container)) {
            $games = @(Get-ChildItem -LiteralPath $GameData -Directory -Force -ErrorAction SilentlyContinue) + @(Get-Item -LiteralPath $GameData -Force)
            $game = @($games | Where-Object { $_.CreationTime -le $start.AddMinutes(1) -and $_.CreationTime -ge $start.AddHours(-$Hours) } | Sort-Object CreationTime -Descending) | Select-Object -First 1
            if ($game) {
                $label = 'A game'
                if ($game.Name -ine 'RenPy') { $label = 'The game "{0}"' -f ($game.Name -replace '-\d{8,}$', '') }
                Add-Finding -Rule 'ORIGIN-GAME' -Severity Low -Category Trace -Title 'A game was started for the first time just before the infection' `
                    -Target $game.FullName -Detail ('{0} built with Ren''Py ran on {1}. Many good games use Ren''Py, and so do the fake ones that bring this malware. Do not start it again.' -f $label, (Get-DateText $game.CreationTime -Time))
            }
        }
    }
    Stop-Check
}

function Get-PublicConnection {
    param([int]$ProcessId)

    try {
        foreach ($connection in @(Get-NetTCPConnection -OwningProcess $ProcessId -State Established -ErrorAction Stop)) {
            $address = [string]$connection.RemoteAddress
            if ($address -notmatch '^(127\.|10\.|192\.168\.|169\.254\.|172\.(1[6-9]|2\d|3[01])\.|0\.|::|fe80|f[cd])') { return ('{0}:{1}' -f $address, $connection.RemotePort) }
        }
    } catch { }
    return ''
}

function Get-BuildToolVerdict {
    param([string]$Path, [string]$CommandLine, [string]$Remote = '', [bool]$Infected = $false)

    # Visual Studio brings its own MSBuild. The copy inside Windows is started
    # with a project to build. The malware starts it with nothing and puts its
    # own code into it, or hands it a project from a temporary folder.
    $verdict = [pscustomobject]@{ Severity = ''; Reason = '' }
    if ($Path -and $Path -notmatch '(?i)\\Microsoft\.NET\\Framework(64)?\\') { return $verdict }
    $rest = ''
    if ($CommandLine) { $rest = ([regex]::Replace($CommandLine, '^\s*("[^"]*"|\S+)\s*', '')).Trim() }

    if ($rest -match '(?i)\\(temp|programdata|appdata)\\.*(proj|\.xml|\.targets|\.props)\b') { $verdict.Reason = 'it was told to build a project from a hidden folder' }
    elseif ($rest -match '(?i)(^|[\s"\\/])Build_[0-9a-f]{6,}\.[a-z]{2,3}proj\b') { $verdict.Reason = 'it was told to build a project with a made-up name' }
    elseif ($CommandLine -and -not $rest) { $verdict.Reason = 'it runs without anything to build' }
    elseif ($Infected -and -not $CommandLine) { $verdict.Reason = 'it runs on a PC with the fake game' }
    if (-not $verdict.Reason) { return $verdict }

    $verdict.Severity = 'Medium'
    if ($Remote) { $verdict.Reason += ' and is connected to ' + $Remote }
    if ($Remote -or $Infected) { $verdict.Severity = 'High' }
    return $verdict
}

function Read-DefenderEvent {
    param($Record)

    if ($Record.PSObject.Properties['Threat']) { return $Record }
    $fields = @{}
    foreach ($node in @(([xml]$Record.ToXml()).Event.EventData.Data)) { $fields[[string]$node.Name] = [string]$node.'#text' }
    return [pscustomobject]@{ Time = $Record.TimeCreated; Threat = $fields['Threat Name']; Id = $fields['Threat ID']; Path = $fields['Path'] }
}

function Get-DefenderThreatName {
    param([long]$Id, [hashtable]$Names = @{})
    if ($Names.ContainsKey([string]$Id)) { return [string]$Names[[string]$Id] }
    try { return [string](Get-MpThreat -ThreatID $Id -ErrorAction Stop | Select-Object -First 1).ThreatName } catch { return '' }
}

function Test-DefenderHistory {
    param([object[]]$Events = $null, [object]$Preference = $null, [int]$Days = 180)

    Start-Check 'What Defender already caught'

    if ($null -eq $Events) {
        $Events = @()
        try {
            $Events = @(Get-WinEvent -FilterHashtable @{ LogName = 'Microsoft-Windows-Windows Defender/Operational'; Id = @(1116, 1117); StartTime = (Get-Date).AddDays(-$Days) } -MaxEvents 1000 -ErrorAction Stop)
        } catch { }
    }

    # A stealer needs seconds. When Defender takes the file away afterwards the
    # PC is clean, but the stolen session still works.
    $caught = [ordered]@{}
    $names = @{}
    foreach ($record in $Events) {
        try { $entry = Read-DefenderEvent $record } catch { continue }
        if (-not $entry.Threat) { continue }
        if ($entry.Id) { $names[[string]$entry.Id] = [string]$entry.Threat }
        $place = ''
        if ([string]$entry.Path -match '(?i)(?:^|;\s*)(?:container)?(?:file|folder|startup):_([^;]+)') { $place = $Matches[1].Trim() }
        if ($place -and ((Test-QuietPath $place) -or $place -match 'MrBeast-Discord-Scam-Remover')) { continue }
        if ($entry.Threat -notmatch $script:StealerThreats -and [string]$entry.Path -notmatch $script:FamilyPlaces) { continue }
        $name = [string]$entry.Threat
        if (-not $caught.Contains($name)) { $caught[$name] = [pscustomobject]@{ First = $entry.Time; Last = $entry.Time; Place = $place; Running = $false } }
        if ($entry.Time -lt $caught[$name].First) { $caught[$name].First = $entry.Time }
        if ($entry.Time -gt $caught[$name].Last) { $caught[$name].Last = $entry.Time }
        if ([string]$entry.Path -match '(?i)(^|;\s*)(process|behavior):_pid:') { $caught[$name].Running = $true }
    }
    foreach ($name in @($caught.Keys | Select-Object -First 5)) {
        $item = $caught[$name]
        $detail = '{0}, {1}. ' -f $name, (Get-DateText $item.First -Time)
        if ($item.Running) { $detail += 'It was already running, so treat your accounts as stolen.' }
        else { $detail += 'If it was opened before that, your accounts are stolen, and removing the file did not change that.' }
        $target = $item.Place
        if (-not $target) { $target = $name }
        Add-Finding -Rule 'DEFENDER-HISTORY' -Severity Low -Category Trace -Title 'Defender already caught a password stealer here' `
            -Target $target -Detail $detail -Data @{ When = $item.First; Running = $item.Running }
    }

    # "Allow on device" is one click, and videos about cheats ask for it.
    if ($null -eq $Preference) { $Preference = Get-DefenderPreference }
    if ($Preference) {
        $ids = @($Preference.ThreatIDDefaultAction_Ids | Where-Object { $_ })
        $orders = @($Preference.ThreatIDDefaultAction_Actions)
        for ($index = 0; $index -lt $ids.Count; $index++) {
            if (@('6', 'Allow') -notcontains [string]$orders[$index]) { continue }
            $name = Get-DefenderThreatName -Id ([long]$ids[$index]) -Names $names
            if ($name -notmatch $script:StealerThreats) { continue }
            Add-Finding -Rule 'DEFENDER-ALLOWED' -Severity Medium -Category Posture -Title 'Defender was told to let a password stealer run' `
                -Target ('Allowed threat :: ' + $name) -Detail 'Somebody chose "Allow on device" for it. Until this is removed, Defender ignores the malware.' `
                -Data @{ Kind = 'Allowed'; Value = [string]$ids[$index] }
        }
    }

    Stop-Check
}

#endregion

#region what stays after the theft

# Stealing takes a minute. After that the malware puts other programs on the
# PC, and those stay. People whose account sent the MrBeast message found two
# of them: gVim in a folder with a random name, and a script dressed up as the
# source code of a program. Deception.Pro and Malwarebytes described the rest.
# Nearly every program here is real and signed. The folder gives it away.

function Test-RandomFolder {
    param([string]$Folder)

    # Twelve hex characters, directly in a folder where every program may write.
    if (-not $Folder) { return $false }
    $name = Split-Path -Leaf $Folder
    if ($name -notmatch '^[0-9a-fA-F]{12}$' -or $name -notmatch '[a-fA-F]') { return $false }
    $parent = ([string](Split-Path -Parent $Folder)).TrimEnd('\')
    if ($parent -match '(?i)^[a-z]:\\(programdata|users\\public|users\\[^\\]+\\appdata\\(local|roaming))$') { return $true }
    return (@($env:APPDATA, $env:LOCALAPPDATA, $env:ProgramData, $env:PUBLIC) -contains $parent)
}

function Get-OriginalName {
    param([string]$Path)
    # The name its maker gave a program. Renaming the file does not change it.
    try { return ([string][Diagnostics.FileVersionInfo]::GetVersionInfo($Path).OriginalFilename).Trim() -replace '(?i)\.mui$', '' } catch { return '' }
}

function Test-IsScratchFolder {
    param([string]$Folder)
    return ($Folder -match '(?i)\\(temp|downloads)(\\|$)')
}

function Get-LooseLibrary {
    param([object[]]$Files)

    foreach ($file in @($Files | Where-Object { $_.Extension -ieq '.dll' } | Select-Object -First 40)) {
        $hash = Get-FileSha256 $file.FullName
        if ($hash -and $script:KnownHashes.ContainsKey($hash)) { return $file }
        $state = Get-SignatureState $file.FullName
        if ($state -and $state -ne 'Valid') { return $file }
    }
    return $null
}

function Get-StayVerdict {
    param([string]$Folder)

    $verdict = [pscustomobject]@{ High = $false; Reason = ''; Folder = $Folder }
    if (-not $Folder -or ($Folder + '\') -notmatch $script:UserWritable) { return $verdict }
    if ((Test-QuietPath $Folder) -or -not (Test-Path -LiteralPath $Folder -PathType Container)) { return $verdict }
    $files = @(Get-ChildItem -LiteralPath $Folder -File -Force -ErrorAction SilentlyContinue | Select-Object -First 200)
    $names = @($files | ForEach-Object { $_.Name.ToLowerInvariant() })
    $programs = @($files | Where-Object { $_.Extension -ieq '.exe' } | Select-Object -First 10)
    $random = Test-RandomFolder $Folder

    # 1. NetSupport. Schools and companies use it, but they install it.
    if ($names -contains 'client32.ini') {
        $settings = Get-TextHead -Path (Join-Path $Folder 'client32.ini') -Bytes 65536
        $remote = @($programs | Where-Object { $_.Name -ieq 'client32.exe' -or (Get-OriginalName $_.FullName) -ieq 'client32.exe' }) | Select-Object -First 1
        $verdict.Reason = 'NetSupport lets somebody else control this PC, and here it was not installed the normal way'
        if ($remote -and $remote.Name -ine 'client32.exe') {
            $verdict.High = $true
            $verdict.Reason = 'NetSupport lets somebody else control this PC, and here it hides under the name {0}' -f $remote.Name
        } elseif ($settings -match '(?im)^\s*(silent\s*=\s*1|SysTray\s*=\s*0|HideWhenIdle\s*=\s*1)\s*$') {
            $verdict.High = $true
            $verdict.Reason = 'NetSupport lets somebody else control this PC, and here it was told to stay out of sight'
        }
        return $verdict
    }

    # 2. A copy of MSBuild under another name. It builds and starts whatever
    # the project file beside it says.
    foreach ($program in $programs) {
        if ($program.Name -ieq 'MSBuild.exe' -or (Get-OriginalName $program.FullName) -ine 'MSBuild.exe') { continue }
        $verdict.High = $true
        $verdict.Reason = '{0} is MSBuild, a Microsoft program, under another name. It starts whatever the project beside it says' -f $program.Name
        return $verdict
    }

    # 3. gVim, a real text editor that loads a changed DLL.
    if ($names -contains 'gvim.exe') {
        $library = Get-LooseLibrary @($files | Where-Object { $_.Name -match '(?i)^vim(32|64)\.dll$' })
        $installed = (Test-Path -LiteralPath (Join-Path $Folder 'defaults.vim')) -or (Test-Path -LiteralPath (Join-Path $Folder 'syntax') -PathType Container)
        if ($random -or ($library -and -not $installed)) {
            $verdict.High = $true
            $verdict.Reason = 'gVim is a real text editor, but nobody installs it here'
            if ($library) { $verdict.Reason += '. The malware is {0}, which gVim loads' -f $library.Name }
            return $verdict
        }
    }

    # 4. AutoIt with its script under the name of an Electron archive.
    $tool = @($programs | Where-Object { $_.Name -match '(?i)^AutoIt3(_x64)?\.exe$' -or (Get-OriginalName $_.FullName) -match '(?i)^AutoIt3(_x64)?\.exe$' }) | Select-Object -First 1
    if ($tool -and ($random -or $names -contains 'app.asar')) {
        $verdict.High = $true
        $verdict.Reason = '{0} is AutoIt, a real tool that runs scripts. Here it runs a script that was hidden on purpose' -f $tool.Name
        return $verdict
    }

    # 5. Windows keeps keys in this place and nothing that can run.
    if ($Folder -match '(?i)\\Microsoft\\Crypto\\[^\\]+$' -and @($files | Where-Object { $_.Extension -match '(?i)^\.(csproj|sln|wsf|vbs|js|cmd|bat|ps1|exe|dll)$' }).Count -gt 0) {
        $verdict.High = $true
        $verdict.Reason = 'Windows keeps nothing but keys in this place. The malware put its own files here and made them look like the source code of a program'
        return $verdict
    }

    # 6. A script that starts with Windows, between files that look like the
    # source code of a program. Developers keep projects somewhere else.
    if (-not (Test-IsScratchFolder $Folder)) {
        foreach ($project in @($files | Where-Object { $_.Extension -ieq '.csproj' } | Select-Object -First 5)) {
            $script = @($files | Where-Object { $_.BaseName -ieq $project.BaseName -and $_.Extension -match '(?i)^\.(wsf|vbs|vbe|js|jse|hta)$' }) | Select-Object -First 1
            if ($script) {
                $verdict.High = $true
                $verdict.Reason = '{0} is a script that starts by itself. The files around it only make the folder look like the source code of a program' -f $script.Name
                return $verdict
            }
            $text = Get-TextHead -Path $project.FullName -Bytes 1MB
            foreach ($match in [regex]::Matches($text, '(?i)<UsingTask[^>]+AssemblyFile\s*=\s*"([^"]+)"')) {
                $leaf = ($match.Groups[1].Value -split '[\\/)]')[-1]
                $library = Get-LooseLibrary @($files | Where-Object { $_.Name -ieq $leaf })
                if (-not $library) { continue }
                $verdict.High = $true
                $verdict.Reason = '{0} makes MSBuild, a Microsoft program, load {1}, which has no valid signature' -f $project.Name, $library.Name
                return $verdict
            }
        }
    }

    # 7. Any other signed program beside a DLL that is not, in such a folder.
    if ($random -and $programs.Count -gt 0 -and -not (Test-IsInstalled $Folder)) {
        $library = Get-LooseLibrary $files
        $signed = @($programs | Where-Object { Test-IsSigned $_.FullName }) | Select-Object -First 1
        if ($library -and $signed) {
            $verdict.High = ($script:KnownHashes.ContainsKey([string](Get-FileSha256 $library.FullName)) -or @($names -match '^iomap(64)?\.sys$').Count -gt 0)
            $verdict.Reason = '{0} is a signed program that nobody installed, in a folder with a random name, beside {1}, which has no valid signature' -f $signed.Name, $library.Name
        }
    }
    return $verdict
}

function Get-StartVerdict {
    param([string]$Command)

    # Looks at everything a command names, not only at the program it starts:
    # wscript, conhost and MSBuild are part of Windows, their script is not.
    $verdict = [pscustomobject]@{ High = $false; Reason = ''; Folder = ''; Program = '' }
    if (-not $Command) { return $verdict }
    $text = $Command
    try { $text = [Environment]::ExpandEnvironmentVariables($Command) } catch { }
    if ($text -notmatch $script:UserWritable) { return $verdict }

    $seen = @{}
    foreach ($match in [regex]::Matches($text, '(?i)[a-z]:\\[^"|<>*?\r\n]+?\.(?:exe|com|scr|bat|cmd|ps1|vbs|vbe|js|jse|wsf|hta|a3x|asar|[a-z]{2,3}proj)(?=["'',;\s]|$)')) {
        $path = $match.Value
        $folder = Split-Path -Parent $path
        if ($seen.ContainsKey($folder)) { continue }
        $seen[$folder] = $true
        $stay = Get-StayVerdict $folder
        if ($stay.Reason) {
            # Something starts it with Windows, so this is no forgotten download.
            $verdict.High = ($stay.High -or (Test-RandomFolder $folder))
            $verdict.Reason = $stay.Reason
            $verdict.Folder = $folder
            $verdict.Program = $path
            return $verdict
        }
        if ((Test-RandomFolder $folder) -and -not (Test-Path -LiteralPath $path)) {
            $leaf = Split-Path -Leaf $path
            $verdict.High = ($leaf -match '(?i)^(gvim|AutoIt3(_x64)?)\.exe$')
            $verdict.Reason = '{0} is gone already, but this entry still tries to start it from a folder with a random name' -f $leaf
            $verdict.Program = $path
            return $verdict
        }
    }
    return $verdict
}

function Add-StayFolder {
    param($Verdict)

    $severity = 'Medium'
    $title = 'Program worth checking'
    if ($Verdict.High) { $severity = 'High'; $title = 'Malware that stayed after the theft' }
    $detail = $Verdict.Reason + '.'
    if (-not $Verdict.High) { $detail += ' Say no if you know it.' }
    # Remembered, so the second look after the cleanup finds the place again.
    if (-not $script:StayFolders.Contains($Verdict.Folder)) { $script:StayFolders.Add($Verdict.Folder) }
    Add-Finding -Rule 'AFTER-FOLDER' -Severity $severity -Category File -Title $title -Target $Verdict.Folder -Detail $detail
}

function Get-BrowserHostEntries {
    param([string[]]$Bases = $null)

    # Programs an extension may talk to. Each one is a key that names a small
    # file, and that file names the program.
    if ($null -eq $Bases) {
        $Bases = @(foreach ($hive in @('HKCU:', 'HKLM:')) {
                foreach ($name in @('Google\Chrome', 'Microsoft\Edge', 'Chromium', 'BraveSoftware\Brave-Browser', 'Vivaldi')) { "$hive\SOFTWARE\$name\NativeMessagingHosts" }
            })
    }
    foreach ($base in $Bases) {
        foreach ($key in @(Get-ChildItem -LiteralPath $base -ErrorAction SilentlyContinue)) {
            $manifest = [Environment]::ExpandEnvironmentVariables([string]$key.GetValue(''))
            $folder = ''
            if ($manifest -match '(?i)^[a-z]:\\.+\\[^\\]+$') { $folder = Split-Path -Parent $manifest }
            [pscustomobject]@{ Name = $key.PSChildName; Key = $base + '\' + $key.PSChildName; Folder = $folder }
        }
    }
}

function Test-BrowserBackdoor {
    param([object[]]$Hosts = $null, [string]$LocalAppData = $env:LOCALAPPDATA, [string[]]$PolicyKeys = $null)

    # Needle: an extension that is not from the store, and a small program
    # beside it that lets the extension read the files on this PC.
    if ($null -eq $Hosts) { $Hosts = @(Get-BrowserHostEntries) }
    $found = $false
    foreach ($entry in $Hosts) {
        $files = @()
        if ($entry.Folder -match $script:UserWritable) { $files = @(Get-ChildItem -LiteralPath $entry.Folder -File -Force -Recurse -Depth 1 -ErrorAction SilentlyContinue | Select-Object -First 60) }
        $shield = @($files | Where-Object { $_.Name -ieq 'defender-exclusions.ps1' }).Count -gt 0
        if ($entry.Name -ine 'com.filelister' -and -not $shield) { continue }
        $found = $true
        Add-Finding -Rule 'AFTER-HOST' -Severity High -Category Browser -Title 'An extension can read the files on this PC' -Target $entry.Key `
            -Detail ('{0} connects a browser extension with a program outside the browser. The Needle malware sets this up.' -f $entry.Name) -Data @{ Path = $entry.Key }
        if ($files.Count -gt 0) {
            Add-Finding -Rule 'AFTER-FOLDER' -Severity High -Category File -Title 'Malware that stayed after the theft' -Target $entry.Folder `
                -Detail 'The program the malicious browser extension talks to.'
        }
    }

    # Every app has its own folder in Packages. None is called Extensions.
    if ($LocalAppData) {
        $folder = Join-Path $LocalAppData 'Packages\Extensions'
        if (Test-Path -LiteralPath $folder -PathType Container) {
            $parts = @(Get-ChildItem -LiteralPath $folder -File -Force -Recurse -Depth 2 -ErrorAction SilentlyContinue |
                Where-Object { $_.Name -match '(?i)^(manifest\.json|background\.js|content\.js|popup\.js|cfg\.json|(base|meta)\.zip)$' })
            if ($parts.Count -gt 0) {
                $found = $true
                Add-Finding -Rule 'AFTER-FOLDER' -Severity High -Category File -Title 'Malware that stayed after the theft' -Target $folder `
                    -Detail 'A browser extension that is not from a store. Windows has no such folder, and the Needle malware keeps its extension here.'
            }
        }
    }

    if ($null -eq $PolicyKeys) { $PolicyKeys = @('HKCU:\SOFTWARE\Policies\Microsoft\Edge', 'HKCU:\SOFTWARE\Policies\Google\Chrome') }
    foreach ($key in $PolicyKeys) {
        $item = $null
        try { $item = Get-Item -LiteralPath $key -ErrorAction Stop } catch { continue }
        if ($item.GetValueNames() -notcontains 'ExtensionDeveloperModeSettings' -or [string]$item.GetValue('ExtensionDeveloperModeSettings') -ne '0') { continue }
        $severity = 'Medium'
        if ($found) { $severity = 'High' }
        Add-Finding -Rule 'AFTER-POLICY' -Severity $severity -Category Browser -Title 'A policy lets extensions in that are not from the store' `
            -Target ($key + ' :: ExtensionDeveloperModeSettings') -Detail 'The Needle malware sets this for its own extension. Say no if this PC belongs to a school or a company.' `
            -Data @{ Path = $key; Name = 'ExtensionDeveloperModeSettings' }
    }
}

function Get-ProcessTable {
    try {
        return @(Get-CimInstance -ClassName Win32_Process -Property ProcessId, ParentProcessId, Name, ExecutablePath, CommandLine, CreationDate -ErrorAction Stop | ForEach-Object {
                [pscustomobject]@{ Id = [int]$_.ProcessId; Parent = [int]$_.ParentProcessId; Name = [string]$_.Name; Path = [string]$_.ExecutablePath; CommandLine = [string]$_.CommandLine; Started = $_.CreationDate }
            })
    } catch { return @() }
}

function Test-AfterProcesses {
    param([object[]]$Processes)

    $table = @{}
    foreach ($process in $Processes) { $table[$process.Id] = $process }
    $folders = @{}
    foreach ($process in $Processes) {
        $target = '{0} (PID {1})' -f $process.Name, $process.Id
        $parent = $table[$process.Parent]
        # Windows gives the number of an ended process to a new one.
        if ($parent -and $parent.Started -and $process.Started -and $parent.Started -gt $process.Started) { $parent = $null }

        if ($process.Path -match $script:UserWritable) {
            $folder = Split-Path -Parent $process.Path
            if (-not $folders.ContainsKey($folder)) {
                $folders[$folder] = Get-StayVerdict $folder
                if ($folders[$folder].High) { Add-StayFolder $folders[$folder] }
            }
            if ($folders[$folder].High) {
                Add-Finding -Rule 'AFTER-PROCESS' -Severity High -Category Process -Title 'Malware that stayed after the theft is running' `
                    -Target $target -Detail (Format-ShortPath $process.Path)
            }
            continue
        }

        # Windows starts these two itself. The malware starts its own copy and
        # hides inside it.
        if ($process.Name -match '(?i)^(smartscreen|unregmp2)\.exe$' -and $parent -and $parent.Path -match $script:UserWritable) {
            Add-Finding -Rule 'AFTER-PROCESS' -Severity High -Category Process -Title 'Malware hides inside a Windows program' -Target $target `
                -Detail ('{0} is part of Windows, but {1} started this copy. Only the running copy is stopped.' -f $process.Name, (Format-ShortPath $parent.Path))
            continue
        }

        if ($script:BrowserExecutables -contains $process.Name -and $parent -and $process.CommandLine -match '(?i)--user-data-dir=' -and
            $process.CommandLine -match '(?i)--(no-sandbox|allow-no-sandbox-job|mute-audio)\b' -and
            ($parent.Name -ieq 'MSBuild.exe' -or (Get-OriginalName $parent.Path) -ieq 'MSBuild.exe')) {
            Add-Finding -Rule 'AFTER-PROCESS' -Severity High -Category Process -Title 'A browser runs where you cannot see it' -Target $target `
                -Detail ('{0} started it. Malware does this to use your accounts from your own PC.' -f $parent.Name)
        }
    }
}

function Test-AfterTheft {
    param(
        [string[]]$Bases = $null,
        [object[]]$Processes = $null,
        [object[]]$Hosts = $null,
        [string]$LocalAppData = $env:LOCALAPPDATA,
        [string[]]$PolicyKeys = $null
    )

    Start-Check 'What stays after the theft'
    if ($null -eq $Bases) { $Bases = @(@($env:APPDATA, $env:LOCALAPPDATA, $env:ProgramData, $env:PUBLIC) | Where-Object { $_ } | Select-Object -Unique) }
    foreach ($base in $Bases) {
        $places = @(Get-ChildItem -LiteralPath $base -Directory -Force -ErrorAction SilentlyContinue | Where-Object { Test-RandomFolder $_.FullName })
        $places += @(Get-ChildItem -LiteralPath (Join-Path $base 'Microsoft\Crypto') -Directory -Force -ErrorAction SilentlyContinue |
            Where-Object { @('DSS', 'Keys', 'PCPKSP', 'RSA', 'SystemKeys', 'TokenBindingKeys') -notcontains $_.Name })
        foreach ($place in $places) {
            $verdict = Get-StayVerdict $place.FullName
            if ($verdict.Reason) { Add-StayFolder $verdict }
        }
    }
    foreach ($folder in $script:StayFolders.ToArray()) {
        $verdict = Get-StayVerdict $folder
        if ($verdict.Reason) { Add-StayFolder $verdict }
    }
    Test-BrowserBackdoor -Hosts $Hosts -LocalAppData $LocalAppData -PolicyKeys $PolicyKeys
    if ($null -eq $Processes) { $Processes = @(Get-ProcessTable) }
    Test-AfterProcesses -Processes $Processes
    Stop-Check
}

#endregion

#region persistence checks

function Test-IsPackedPython {
    param([string]$Path)

    # PyInstaller ends its archive with this signature.
    try {
        $stream = [IO.File]::Open($Path, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::ReadWrite)
        try {
            $size = [int][Math]::Min(65536, $stream.Length)
            [void]$stream.Seek(-$size, [IO.SeekOrigin]::End)
            $buffer = New-Object byte[] $size
            $read = $stream.Read($buffer, 0, $size)
            $tail = [Text.Encoding]::GetEncoding(28591).GetString($buffer, 0, $read)
            return $tail.Contains(('MEI' + [char]12 + [char]11 + [char]10 + [char]11 + [char]14))
        } finally { $stream.Dispose() }
    } catch { return $false }
}

function Add-StartedProgram {
    param([object[]]$Files, $Shell)

    # What those files start, in case the next wave renames the folder.
    $program = ''
    foreach ($file in $Files) {
        if ($file.Extension -ieq '.lnk') {
            if ($Shell) { try { $program = [string]$Shell.CreateShortcut($file.FullName).TargetPath } catch { } }
        } elseif ([Environment]::ExpandEnvironmentVariables((Get-TextHead -Path $file.FullName -Bytes 65536)) -match '(?i)([a-z]:\\[^"<>|\r\n]+?\.exe)') { $program = $Matches[1] }
        if ($program -notmatch '(?i)^[a-z]:\\(programdata|users\\public|users\\[^\\]+\\appdata\\(local|roaming))\\') { $program = ''; continue }
        $folder = Split-Path -Parent $program
        if (-not (Test-Path -LiteralPath $folder -PathType Container) -or (Test-IsInstalled $folder)) { $program = ''; continue }
        Add-Finding -Rule 'GAME-KIT' -Severity High -Category File -Title 'The malware of the fake game' `
            -Target $folder -Detail ('Three startup files start {0} from here.' -f (Split-Path -Leaf $program))
        return
    }
}

function Test-StartupFolders {
    param([string[]]$Folders = $null)

    Start-Check 'Startup folders'

    if ($null -eq $Folders) {
        $Folders = @(
            (Get-UserFolder 'Startup'),
            (Join-Path $env:ProgramData 'Microsoft\Windows\Start Menu\Programs\Startup')
        )
    }

    $shell = $null
    try { $shell = New-Object -ComObject WScript.Shell } catch { }

    $seen = @{}

    foreach ($folder in $folders) {
        if (-not $folder -or -not (Test-Path -LiteralPath $folder)) { continue }

        # The fake game writes the same start three times, as a shortcut, a
        # batch file and an .hta. When one is deleted, the others are left.
        foreach ($group in @(Get-ChildItem -LiteralPath $folder -File -Force -ErrorAction SilentlyContinue | Group-Object BaseName)) {
            $kinds = @($group.Group | ForEach-Object { $_.Extension.ToLowerInvariant() })
            if ($kinds -notcontains '.lnk' -or $kinds -notcontains '.bat' -or $kinds -notcontains '.hta') { continue }
            $trio = @($group.Group | Where-Object { @('.lnk', '.bat', '.hta') -contains $_.Extension })
            if (@($trio | Where-Object { Test-QuietPath $_.FullName }).Count -gt 0) { continue }
            foreach ($file in $trio) { $seen[$file.FullName] = $true }
            Add-Finding -Rule 'STARTUP-TRIO' -Severity High -Category File `
                -Title 'Three startup files that start the malware' -Target $trio[0].FullName `
                -Detail ('{0} is there as .lnk, .bat and .hta. The fake game does that, so it survives when you delete only one.' -f $group.Name) `
                -Data @{ Paths = @($trio | ForEach-Object { $_.FullName }) }
            Add-StartedProgram -Files $trio -Shell $shell
        }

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
                $fake       = Get-ImpostorVerdict -Name $file.BaseName -Command ('"{0}" {1}' -f $target, $arguments)

                if ($isHost -or $hasRemote -or $hasEncoded -or $isAdobe -or $fake.High -or $risk.Score -ge 5) {
                    $causes = New-Object System.Collections.Generic.List[string]
                    if ($fake.High) { $causes.Add($fake.Reason) }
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
                    Add-ImpostorProgram $fake
                    continue
                }

                # Signed applications installed per user are normal here.
                if ($target -and $target -match '(?i)\\appdata\\|\\programdata\\|\\users\\public\\') {
                    if ($fake.Folder) {
                        Add-Finding -Rule 'STARTUP-UNSIGNED' -Severity Medium -Category File `
                            -Title 'Startup shortcut worth checking' -Target $file.FullName `
                            -Detail ('{0} -> {1}' -f $fake.Reason, (Format-ShortPath $target))
                    } elseif ((Test-Path -LiteralPath $target) -and -not (Test-IsSigned $target)) {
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

            if (@('.exe', '.scr', '.com', '.pif') -contains $extension -and -not (Test-IsSigned $file.FullName)) {
                # VVS Stealer and its relatives are packed Python programs that
                # copy themselves here, and put the injection back after every
                # Discord reinstall.
                $hash = Get-FileSha256 $file.FullName
                $known = ($hash -and $script:KnownHashes.ContainsKey($hash))
                $packed = Test-IsPackedPython $file.FullName
                $injected = @($script:Findings | Where-Object { $_.Severity -eq 'High' -and $_.Rule -match '^(DISCORD-|STOLEN-DATA|STEALER-)' }).Count -gt 0
                $detail = 'runs on every logon'
                if ($packed) { $detail += '; it is a packed Python program, the way most Discord stealers are built' }
                if ($known) { $detail = 'known sample: ' + $script:KnownHashes[$hash] + '; ' + $detail }
                elseif ($packed -and $injected) { $detail += '. Discord or stolen data on this PC shows the same infection' }

                if ($known -or ($packed -and $injected)) {
                    Add-Finding -Rule 'STARTUP-STEALER' -Severity High -Category File `
                        -Title 'Stealer that starts with Windows' -Target $file.FullName -Detail $detail -Sha256 $hash
                } else {
                    Add-Finding -Rule 'STARTUP-EXE' -Severity Medium -Category File `
                        -Title 'Unsigned executable in a Startup folder' -Target $file.FullName -Detail $detail -Sha256 $hash
                }
            }
        }
    }

    if ($shell) {
        try { [void][Runtime.InteropServices.Marshal]::ReleaseComObject($shell) } catch { }
    }

    Stop-Check
}

function Test-RunKeys {
    param([string[]]$Keys = @())

    Start-Check 'Run and RunOnce keys'

    if ($Keys.Count -eq 0) {
        $Keys = @(
            'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run',
            'HKCU:\Software\Microsoft\Windows\CurrentVersion\RunOnce',
            'HKLM:\Software\Microsoft\Windows\CurrentVersion\Run',
            'HKLM:\Software\Microsoft\Windows\CurrentVersion\RunOnce',
            'HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run',
            'HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce',
            'HKCU:\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run',
            'HKLM:\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run'
        )
    }

    foreach ($key in $Keys) {
        if (-not (Test-Path -LiteralPath $key)) { continue }

        $item = $null
        try { $item = Get-Item -LiteralPath $key -ErrorAction Stop } catch { continue }

        foreach ($name in $item.GetValueNames()) {
            $value = [string]$item.GetValue($name)
            if (-not $value) { continue }

            $risk = Get-CommandRisk $value
            $fake = Get-ImpostorVerdict -Name $name -Command $value
            if ($risk.Score -lt 3 -and -not $fake.Reason) { continue }

            $why = ($risk.Reasons | Select-Object -First 3) -join '; '
            if (-not $why) { $why = 'command profile' }

            $data = @{ Path = $key; Name = $name }

            if ($fake.High -or ($fake.Reason -and $risk.Score -lt 5)) {
                $severity = 'Medium'
                if ($fake.High) { $severity = 'High' }
                Add-Finding -Rule 'RUN-IMPOSTOR' -Severity $severity -Category Registry `
                    -Title 'Autorun value that hides behind a trusted name' -Target ('{0} :: {1}' -f (Format-ShortPath $key), $name) `
                    -Detail ('{0}  [{1}]' -f (Format-ShortPath $value), $fake.Reason) -Data $data
                Add-ImpostorProgram $fake
            } elseif ($risk.Score -ge 5) {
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
        # Windows keeps its own tasks under \Microsoft. Those never start
        # something from a user folder, so there only that counts.
        $windowsPlace = ($task.TaskPath -like '\Microsoft\*')

        $commands = New-Object System.Collections.Generic.List[string]
        foreach ($action in @($task.Actions)) {
            if (-not $action) { continue }
            $line = ('{0} {1}' -f $action.Execute, $action.Arguments).Trim()
            if ($line) { $commands.Add($line) }
        }

        foreach ($command in $commands) {
            if ($windowsPlace) {
                $plain = $command
                try { $plain = [Environment]::ExpandEnvironmentVariables($command) } catch { }
                if ($plain -notmatch $script:UserWritable) { continue }
            }
            $fake = Get-ImpostorVerdict -Name $task.TaskName -Command $command
            if ($fake.High) {
                Add-Finding -Rule 'TASK-IMPOSTOR' -Severity High -Category Task `
                    -Title 'Scheduled task that hides behind a trusted name' -Target ('{0}{1}' -f $task.TaskPath, $task.TaskName) `
                    -Detail ('{0}  [{1}]' -f (Format-ShortPath $command), $fake.Reason) -Data @{ Name = $task.TaskName; Path = $task.TaskPath }
                Add-ImpostorProgram $fake
                continue
            }
            $risk       = Get-CommandRisk $command
            if ($windowsPlace -and $risk.Score -lt 5) { continue }
            if ($fake.Folder -and $risk.Score -lt 5) {
                Add-Finding -Rule 'TASK-REVIEW' -Severity Medium -Category Task `
                    -Title 'Scheduled task worth checking' -Target ('{0}{1}' -f $task.TaskPath, $task.TaskName) `
                    -Detail ('{0}  [{1}]' -f (Format-ShortPath $command), $fake.Reason) -Data @{ Name = $task.TaskName; Path = $task.TaskPath }
                continue
            }
            $encodedArg = ($risk.Reasons -contains 'long encoded argument')
            $expanded   = $command
            try { $expanded = [Environment]::ExpandEnvironmentVariables($command) } catch { }
            $userPath   = ($expanded -match '(?i)\\(temp|appdata|localappdata|startup|start menu|downloads)\\')

            $signed = $false
            if ($userPath -and $risk.Score -lt 5) {
                $exe = Get-CommandTargetPath $command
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
    param([object[]]$Services = $null)

    Start-Check 'Services'

    if ($null -eq $Services) {
        $Services = @()
        try { $Services = @(Get-CimInstance -ClassName Win32_Service -ErrorAction Stop) } catch { }
    }

    foreach ($service in $Services) {
        $image = [string]$service.PathName
        if (-not $image) { continue }

        $stay = Get-StartVerdict $image
        if ($stay.High) {
            Add-Finding -Rule 'SERVICE-USERPATH' -Severity High -Category Service `
                -Title 'Service that starts malware' -Target $service.Name `
                -Detail ('{0} -> {1}  [{2}]' -f $service.State, (Format-ShortPath $image), $stay.Reason) -Data @{ Tier = 'Fix' }
            Add-ImpostorProgram $stay
        } elseif ($image -match $script:GameKitPath) {
            Add-Finding -Rule 'SERVICE-USERPATH' -Severity High -Category Service `
                -Title 'Service that starts the malware of the fake game' -Target $service.Name `
                -Detail ('{0} -> {1}' -f $service.State, (Format-ShortPath $image)) -Data @{ Tier = 'Fix' }
        } elseif ($image -match '(?i)\\(appdata|windows\\temp|users\\public)\\') {
            Add-Finding -Rule 'SERVICE-USERPATH' -Severity High -Category Service `
                -Title 'Service runs from a user-writable folder' -Target $service.Name `
                -Detail ('{0} -> {1}' -f $service.State, (Format-ShortPath $image))
        }
    }

    Stop-Check
}

function Test-WmiPersistence {
    param([object[]]$Consumers = $null)

    Start-Check 'WMI event subscriptions'

    try {
        if ($null -eq $Consumers) { $Consumers = @(Get-CimInstance -Namespace 'root/subscription' -ClassName 'CommandLineEventConsumer' -ErrorAction Stop) }
        foreach ($consumer in $Consumers) {
            $command = [string]$consumer.CommandLineTemplate
            if (-not $command) { $command = [string]$consumer.ExecutablePath }
            $risk = Get-CommandRisk $command

            # SILENT starts itself this way from the user profile. No normal
            # program does that with an unsigned file.
            $program = Get-CommandTargetPath $command
            $foreign = ($program -match $script:UserWritable -and (Test-Path -LiteralPath $program -PathType Leaf) -and -not (Test-IsSigned $program))
            $stay = Get-StartVerdict $command
            if ($risk.Score -lt 4 -and -not $foreign -and -not $stay.High) { continue }

            $why = ($risk.Reasons | Select-Object -First 3) -join '; '
            if ($foreign) { $why = (@('starts an unsigned program from a user folder') + @($why | Where-Object { $_ })) -join '; ' }
            if ($stay.High) { $why = $stay.Reason; Add-ImpostorProgram $stay }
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
    param([string]$Root = 'HKCU:\Software\Classes\CLSID')

    Start-Check 'COM hijacks'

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
            } elseif ($clean -match '(?i)^(.+?\.(?:dll|exe|ocx|cpl|ax|tlb))(?:\s|$)') {
                # A user name can hold a space.
                $clean = $Matches[1]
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

function Test-ShellHandlers {
    param([string]$Classes = 'HKCU:\Software\Classes', [string]$Environment = 'HKCU:\Environment')

    # Windows starts some of its own programs with administrator rights and
    # without asking. These per-user entries make them start something else.
    # The SILENT stealer uses them, and Windows never creates them itself.
    foreach ($entry in @(@('ms-settings', 'open'), @('mscfile', 'open'), @('exefile', 'open'), @('exefile', 'runas'))) {
        $key = '{0}\{1}\shell\{2}' -f $Classes, $entry[0], $entry[1]
        $command = ''
        try { $command = [string](Get-Item -LiteralPath ($key + '\command') -ErrorAction Stop).GetValue('') } catch { continue }
        if (-not $command -or $command -match '^"%1" %\*$') { continue }
        Add-Finding -Rule 'SHELL-HANDLER' -Severity High -Category Registry `
            -Title 'A Windows program was redirected' -Target $key `
            -Detail ('{0} starts: {1}' -f $entry[0], $command) -Data @{ Path = $key }
    }

    $windir = ''
    try { $windir = [string](Get-Item -LiteralPath $Environment -ErrorAction Stop).GetValue('windir') } catch { }
    if ($windir -and $windir.TrimEnd('\') -ine $env:SystemRoot.TrimEnd('\')) {
        Add-Finding -Rule 'WINDIR-OVERRIDE' -Severity High -Category Registry `
            -Title 'The Windows folder was redirected for your account' -Target ($Environment + ' :: windir') `
            -Detail $windir -Data @{ Path = $Environment; Name = 'windir' }
    }
}

function Test-SystemTampering {
    Start-Check 'System-wide autostart tampering'

    Test-ShellHandlers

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
                $debugPath = Get-CommandTargetPath $debugger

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

function Get-ProcessCommandLine {
    param($Process)

    $line = ''
    if ($Process.PSObject.Properties['CommandLine']) { try { $line = [string]$Process.CommandLine } catch { } }
    if (-not $line -and $Process -is [Diagnostics.Process]) {
        try { $line = [string](Get-CimInstance -ClassName Win32_Process -Filter ('ProcessId={0}' -f $Process.Id) -ErrorAction Stop).CommandLine } catch { }
    }
    return $line
}

function Test-MaliciousProcesses {
    param([object[]]$Processes = $null)

    Start-Check 'Known scam processes'

    if ($null -eq $Processes) {
        $Processes = @()
        try { $Processes = @(Get-Process -ErrorAction SilentlyContinue) } catch { $Processes = @() }
    }

    $claims = @{}
    $names = @('Berok', 'Retev')
    $game = @($script:Findings | Where-Object { $_.Severity -eq 'High' -and $_.Rule -match '^(GAME-|AFTER-|STARTUP-TRIO|IMPOSTOR-PROGRAM)' }).Count -gt 0
    foreach ($process in $Processes) {
        $name = [string]$process.ProcessName
        $knownName = ($names -contains $name)
        $isJavaName = ($name -ieq 'javaw' -or $name -ieq 'java')

        $path = ''
        try { if ($process.Path) { $path = [string]$process.Path } } catch { }

        if ($path -match $script:GameKitPath) {
            Add-Finding -Rule 'GAME-PROCESS' -Severity High -Category Process `
                -Title 'The malware of the fake game is running' -Target ('{0}.exe (PID {1})' -f $name, $process.Id) `
                -Detail (Format-ShortPath $path)
            continue
        }

        if ($name -ieq 'MSBuild') {
            $remote = ''
            if ($process -is [Diagnostics.Process]) { $remote = Get-PublicConnection $process.Id }
            elseif ($process.PSObject.Properties['Remote']) { $remote = [string]$process.Remote }
            $verdict = Get-BuildToolVerdict -Path $path -CommandLine (Get-ProcessCommandLine $process) -Remote $remote -Infected $game
            if ($verdict.Severity) {
                Add-Finding -Rule 'GAME-MSBUILD' -Severity $verdict.Severity -Category Process `
                    -Title 'The malware hides inside MSBuild' -Target ('{0}.exe (PID {1})' -f $name, $process.Id) `
                    -Detail ('MSBuild is a real part of Windows, but {0}. Only the running copy is stopped.' -f $verdict.Reason)
            }
            continue
        }

        if (-not $knownName -and -not $isJavaName) {
            if ($path -notmatch $script:UserWritable -or $claims.ContainsKey($path)) { continue }
            $claim = Get-SignerClaim $path
            $claims[$path] = $true
            if ($claim.SelfSigned -and $claim.Famous) {
                Add-Finding -Rule 'IMPOSTOR-PROCESS' -Severity High -Category Process `
                    -Title 'A program with a forged certificate is running' -Target ('{0}.exe (PID {1})' -f $name, $process.Id) `
                    -Detail ('{0} - the certificate says {1}, but it was not issued to them' -f (Format-ShortPath $path), $claim.Famous)
            }
            continue
        }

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
                continue
            }
        }

        $jar = Get-JavaProgramPath (Get-ProcessCommandLine $process)
        if ($jar -match '(?i)\.(dll|exe|sys|scr|ocx|png|jpe?g|ico|gif|txt|log|dat|tmp)$') {
            Add-Finding -Rule 'JAVA-PROCESS' -Severity High -Category Process `
                -Title 'Java is running a disguised program' -Target ('{0}.exe (PID {1})' -f $name, $process.Id) `
                -Detail ('it runs {0}, which is not named like a Java program' -f (Format-ShortPath $jar))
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
                if ($valueName -notmatch '(?i)adobearm|pp3mlu|curandle|s836|\\InProcSvr32\\|\\temp\\.*\.ps1') { continue }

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
        $address = [string]$connection.RemoteAddress
        $after = ($script:AfterAddresses -contains $address)
        if (-not $after -and $script:KnownC2 -notcontains $address) { continue }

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
        # The programs that stay behind work inside MSBuild and other real ones.
        if ($after -and @('MSBuild', 'smartscreen', 'unregmp2', 'gvim', 'AutoIt3', 'client32') -contains $processName) { $isHost = $true }
        if ($after -and $processPath -match $script:UserWritable) { $isLoose = $true }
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

    foreach ($domain in @(Get-DnsCacheC2Hits -Text $DnsText -Domains $script:GameDomains)) {
        Add-Finding -Rule 'GAME-DNS' -Severity Low -Category Trace `
            -Title 'Fake game domain in the DNS cache' -Target $domain `
            -Detail 'recent lookup; the fake games were downloaded here, or the malware talks to it'
    }

    foreach ($domain in @(Get-DnsCacheC2Hits -Text $DnsText -Domains $script:AfterDomains)) {
        Add-Finding -Rule 'AFTER-DNS' -Severity Low -Category Trace `
            -Title 'Domain of the malware in the DNS cache' -Target $domain `
            -Detail 'recent lookup; the malware is downloaded from here, or what stays after the theft talks to it'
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

    # Browsers and Discord write to these files all day. That only means
    # something when there is malware on the PC.
    $infected = @($script:Findings | Where-Object { $_.Severity -eq 'High' }).Count -gt 0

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
            if ($infected -and $age.TotalMinutes -ge 0 -and $age.TotalMinutes -le 10) {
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

            if ($infected -and $recent.Count -gt 0) {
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

    $hit = ''
    if ($text -match '\\appdata\\roaming\\adobe\\arm(?:\\|$)' -or $text -match '(?:^|\\)adobearm\.vbs$') {
        $hit = 'folder where the MrBeast scam hides its fake AdobeARM.exe'
    } elseif (@($text -split '\\' | Where-Object { $_ -match $script:JliStagingPattern }).Count -gt 0 -and $text -match '\\temp\\') {
        $hit = 'fake Java folder of the Geaix stealer'
    } elseif ($text -match '(?:^|\\)inprocsvr32(?:\\|$)') {
        $hit = 'folder where the fake game keeps its malware'
    } elseif ($text -match '(?:^|\\)(?:berok|retev)\.exe$') {
        $hit = 'program of the giveaway kit'
    } elseif ($text -match '\\temp\\winsyssvc(?:\\|$)' -or $text -match '\\appdata\\local\\(?:servicehelper|hostservice|nyx-local|xeno\\workspace)(?:\\|$)' -or
              $text -match '(?:^|\\)windowssystemservice\.exe$') {
        $hit = 'folder or program of a Discord stealer'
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

function Test-LockedDesktop {
    param(
        [string[]]$PolicyKeys = @(
            'HKCU:\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer',
            'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer'
        ),
        [string]$AdvancedKey = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced',
        [string]$KeyboardKey = 'HKLM:\SYSTEM\CurrentControlSet\Control\Keyboard Layout'
    )

    # The HADES stealer blocks every browser, the Windows key and the taskbar
    # so that the owner cannot sign in to Discord and end the session.
    $browsers = '^(chrome|msedge|firefox|opera|operagx|opera_gx|brave|vivaldi|chromium|browser)\.exe$'
    $helpers = '^(taskmgr|regedit|powershell|pwsh|cmd|msconfig|mbam|mbamservice|adwcleaner|hijackthis|autoruns|autoruns64|procexp|procexp64|securityhealthsystray|mrt)\.exe$'
    $read = { param($key) try { Get-Item -LiteralPath $key -ErrorAction Stop } catch { $null } }

    $locked = $false
    foreach ($key in $PolicyKeys) {
        $policy = & $read $key
        if (-not $policy) { continue }
        if (@('', '0') -contains [string]$policy.GetValue('DisallowRun')) { continue }
        $list = & $read ($key + '\DisallowRun')
        if (-not $list) { continue }

        $blocked = @($list.GetValueNames() | Where-Object { [string]$list.GetValue($_) -match $browsers -or [string]$list.GetValue($_) -match $helpers })
        $count = @($blocked | Where-Object { [string]$list.GetValue($_) -match $browsers }).Count
        $severity = 'Medium'
        $detail = 'Say no if this PC belongs to a school or a company.'
        if ($count -ge 3) {
            $locked = $true
            $severity = 'High'
            $detail = '{0} browsers are blocked. A stealer does this so that you cannot sign in to Discord and throw it out.' -f $count
        }
        foreach ($name in $blocked) {
            Add-Finding -Rule 'PROGRAM-BLOCKED' -Severity $severity -Category Posture `
                -Title ('Windows was told not to start {0}' -f [string]$list.GetValue($name)) -Target ('{0}\DisallowRun :: {1}' -f $key, $name) `
                -Detail $detail -Data @{ Path = ($key + '\DisallowRun'); Name = $name }
        }
    }

    $severity = 'Medium'
    $detail = 'Malware does this to keep you from working. Say no if this PC belongs to a school or a company.'
    if ($locked) { $severity = 'High'; $detail = 'found together with blocked browsers. Sign out and in again after the cleanup.' }
    $titles = [ordered]@{ NoWinKeys = 'The Windows key shortcuts are off'; NoViewContextMenu = 'The right-click menu is off'; NoSetTaskbar = 'The taskbar settings are locked'; NoTrayItemsDisplay = 'The icons beside the clock are hidden' }
    foreach ($key in $PolicyKeys) {
        $policy = & $read $key
        if (-not $policy) { continue }
        $names = @($titles.Keys | Where-Object { @('', '0') -notcontains [string]$policy.GetValue($_) })
        # One of these can be a personal choice. Three are not.
        if (-not $locked -and $names.Count -lt 3) { continue }
        foreach ($name in $names) {
            Add-Finding -Rule 'DESKTOP-LOCKED' -Severity $severity -Category Posture -Title $titles[$name] `
                -Target ('{0} :: {1}' -f $key, $name) -Detail $detail -Data @{ Path = $key; Name = $name }
        }
    }
    if (-not $locked) { return }

    $advanced = & $read $AdvancedKey
    if ($advanced -and [string]$advanced.GetValue('HideIcons') -eq '1') {
        Add-Finding -Rule 'DESKTOP-LOCKED' -Severity High -Category Posture -Title 'The desktop icons are hidden' `
            -Target ($AdvancedKey + ' :: HideIcons') -Detail $detail -Data @{ Path = $AdvancedKey; Name = 'HideIcons' }
    }
    # Gamers turn the Windows key off too, so this only counts beside blocked
    # browsers. 5B E0 and 5C E0 are the two Windows keys.
    $keyboard = & $read $KeyboardKey
    $map = $null
    if ($keyboard) { $map = $keyboard.GetValue('Scancode Map') }
    if ($map -is [byte[]] -and ([BitConverter]::ToString($map)) -match '00-00-5[BC]-E0') {
        Add-Finding -Rule 'DESKTOP-LOCKED' -Severity High -Category Posture -Title 'The Windows key was switched off' `
            -Target ($KeyboardKey + ' :: Scancode Map') -Detail 'found together with blocked browsers. The key works again after a restart.' `
            -Data @{ Path = $KeyboardKey; Name = 'Scancode Map' }
    }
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
        ),
        [hashtable]$DesktopKeys = @{}
    )

    Start-Check 'Weakened security settings'

    Test-LockedDesktop @DesktopKeys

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

        # Broad exclusions next to one for the malware itself are not the
        # user's choice.
        $infected = @($entries | Where-Object { $_.Level -eq 'High' }).Count -gt 0
        foreach ($entry in $entries) {
            $detail = $entry.Reason
            $severity = $entry.Level
            if ($infected -and $severity -eq 'Medium' -and $entry.Kind -eq 'Path') {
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
            if ($infected) { $severity = 'Medium'; $data.Tier = 'Fix' }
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

function Test-CloudOnlyFile {
    param([object]$File)

    # Reading an online-only OneDrive file would download it. The tool stays
    # offline, so those are skipped.
    $mask = 0x1000 -bor 0x40000 -bor 0x400000
    return (([int]$File.Attributes -band $mask) -ne 0)
}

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

    $family = Get-FamilyTextHit $text
    if ($family -and $script:FamilyWeakMarkers -notcontains $family) { return 'matches a known scam indicator: ' + $family }
    if ($text -match $script:GameKitPath) { return 'starts the malware of the fake game' }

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

    $why = ''
    $risk = Get-CommandRisk $Command
    if ($risk.Score -ge 5) {
        $why = ($risk.Reasons | Select-Object -First 3) -join '; '
        if (-not $why) { $why = 'command profile' }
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
        $stay = Get-StartVerdict $hook.Command
        if ($stay.High) { $verdict = [pscustomobject]@{ Severity = 'High'; Evidence = $stay.Reason } }
        if (-not $verdict) { continue }

        $rule = 'LOGON-HOOK'
        if ($hook.Kind -eq 'GroupPolicy') { $rule = 'POLICY-SCRIPT' }
        Add-Finding -Rule $rule -Severity $verdict.Severity -Category 'Logon hook' `
            -Title $hook.Title -Target $hook.Target `
            -Detail ('{0}. This runs without appearing in the Startup folder or Task Manager.' -f (Format-ShortPath $hook.Command)) `
            -Evidence $verdict.Evidence
        if ($stay.High) { Add-ImpostorProgram $stay }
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
        foreach ($hive in @('HKEY_LOCAL_MACHINE', (Get-UserHive))) {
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
    # The one from Google is called Google Docs Offline.
    if ($meta -match '(?m)^google docs office\r?$|"name"\s*:\s*"google docs office"') { return 'named "Google Docs Office", which Google does not make' }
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
            (Get-UserFolder 'StartMenu'),
            (Get-UserFolder 'CommonStartMenu')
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

function Test-IsJavaArchive {
    param([string]$Path)

    # A .jar is a zip with a manifest and compiled classes.
    try {
        $stream = [IO.File]::Open($Path, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::ReadWrite)
        try {
            if ($stream.ReadByte() -ne 0x50 -or $stream.ReadByte() -ne 0x4B -or $stream.ReadByte() -ne 3) { return $false }
        } finally { $stream.Dispose() }
    } catch { return $false }
    $names = @(Get-ArchiveNames -Path $Path)
    return (($names -contains 'MANIFEST.MF') -and @($names | Where-Object { $_ -like '*.class' }).Count -gt 0)
}

function Test-DisguisedJava {
    param([object[]]$Folders = @())

    # Powercat keeps its last stage as a .jar with the name of a system DLL.
    if ($Folders.Count -eq 0) {
        $Folders = @(
            @{ Path = (Join-Path $env:LOCALAPPDATA 'Microsoft\GameDVR'); Depth = 1 },
            @{ Path = (Join-Path $env:LOCALAPPDATA 'Xeno'); Depth = 4 },
            @{ Path = $env:TEMP; Depth = 2 },
            @{ Path = $env:LOCALAPPDATA; Depth = 1 },
            @{ Path = $env:APPDATA; Depth = 1 }
        )
    }
    $seen = @{}
    foreach ($folder in $Folders) {
        if (-not $folder.Path -or -not (Test-Path -LiteralPath $folder.Path)) { continue }
        $files = @(Get-ChildItem -LiteralPath $folder.Path -File -Force -Recurse -Depth $folder.Depth -ErrorAction SilentlyContinue |
            Where-Object { @('.dll', '.exe', '.scr', '.sys') -contains $_.Extension.ToLowerInvariant() -and $_.Length -gt 100 -and $_.Length -le 200MB })
        foreach ($file in $files) {
            if ($seen.ContainsKey($file.FullName) -or (Test-QuietPath $file.FullName)) { continue }
            $seen[$file.FullName] = $true
            if (-not (Test-IsJavaArchive $file.FullName)) { continue }
            $hash = Get-FileSha256 $file.FullName
            $detail = 'the file is named like a Windows file, but it is a Java program. The Powercat stealer hides this way'
            if ($hash -and $script:KnownHashes.ContainsKey($hash)) { $detail = 'known sample: ' + $script:KnownHashes[$hash] }
            Add-Finding -Rule 'JAVA-DISGUISED' -Severity High -Category File `
                -Title 'Java program disguised as a Windows file' -Target $file.FullName -Detail $detail -Sha256 $hash
        }
    }
}

function Test-JavaSideload {
    param([string]$TempDir = '')

    Start-Check 'Java sideload and disguised Java files'

    if (-not $TempDir) {
        $TempDir = $env:TEMP
        Test-DisguisedJava
    }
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

function Find-SweepFiles {
    param([string]$Top, [int]$Depth = 0)

    # Folder by folder, straight from Windows. The same walk with
    # Get-ChildItem takes several times as long on a full profile.
    $sizes = [long[]]$script:KnownSizes
    $wanted = [regex]'(?i)(^(AdobeARM\.(exe|vbs)|client32\.ini|vim64\.dll)|\.(csproj|wsf))$'
    $queue = New-Object 'System.Collections.Generic.Queue[object]'
    $queue.Enqueue(@([IO.DirectoryInfo]$Top, 0))
    while ($queue.Count -gt 0) {
        $folder, $level = $queue.Dequeue()
        $files = @()
        # One path that is too long makes the quick way fail for its folder.
        try { $files = $folder.GetFiles() } catch { $files = @(Get-ChildItem -LiteralPath $folder.FullName -File -Force -ErrorAction SilentlyContinue) }
        foreach ($file in $files) {
            if ($sizes -contains $file.Length -or $file.Name -match $wanted) { $file }
        }
        $script:Looked += $files.Count
        if ($script:Ui) { $script:Ui.Files = $script:Looked }
        if ($Depth -gt 0 -and $level -ge $Depth) { continue }
        try { $children = $folder.GetDirectories() } catch { $children = @(Get-ChildItem -LiteralPath $folder.FullName -Directory -Force -ErrorAction SilentlyContinue) }
        foreach ($child in $children) {
            if (($child.Attributes -band [IO.FileAttributes]::ReparsePoint) -and (Test-IsLink (Get-Item -LiteralPath $child.FullName -Force -ErrorAction SilentlyContinue))) { continue }
            $queue.Enqueue(@($child, ($level + 1)))
        }
    }
}

function Test-DeepSweep {
    param([object[]]$Roots = $null)

    Start-Check 'Deep sweep'

    # This runs on every scan. There is no separate deep mode to remember: if
    # a check is worth doing, it should happen every time.
    if ($null -eq $Roots) {
        $Roots = @(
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
                $Roots += @{ Path = $drive.Root; Depth = 2 }
            }
        } catch { }
    }

    $seen = @{}
    $script:Looked = 0

    foreach ($root in $Roots) {
        if (-not $root.Path -or -not (Test-Path -LiteralPath $root.Path)) { continue }
        if (Test-QuietPath $root.Path) { continue }

        foreach ($file in @(Find-SweepFiles -Top $root.Path -Depth $root.Depth)) {
            if (Test-QuietPath $file.FullName) { continue }
            if ($seen.ContainsKey($file.FullName)) { continue }
            $seen[$file.FullName] = $true

            if ($file.Name -match '(?i)(^client32\.ini|^vim64\.dll|\.csproj|\.wsf)$') {
                $folder = $file.DirectoryName
                if ($seen.ContainsKey($folder)) { continue }
                $seen[$folder] = $true
                $verdict = Get-StayVerdict $folder
                if ($verdict.Reason) { Add-StayFolder $verdict }
                continue
            }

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

        # PSReadLine ends a line with a backtick when the command goes on.
        $first = $index
        $entries = @(@{ Index = $index; Text = $line })
        $reportedLines[$index] = $true
        while ($entries.Count -lt 12 -and $index + 1 -lt $lines.Count -and ([string]$lines[$index]).TrimEnd().EndsWith('`')) {
            $index++
            $entries += @{ Index = $index; Text = [string]$lines[$index] }
            $reportedLines[$index] = $true
        }

        $why = (($verdict.Reasons | Select-Object -Unique) -join '; ')
        Add-Finding -Rule 'PSHISTORY' -Severity Low -Category Trace `
            -Title 'ClickFix-style command in PowerShell history' `
            -Target ('{0} (line {1})' -f $Path, ($first + 1)) `
            -Detail ('{0} [{1}]' -f (Get-CommandPreview $line 120), $why) `
            -Data @{ Path = $Path; Entries = $entries }
        $reported++
    }

    # A pasted command can span several lines, and PSReadLine stores
    # multi-line entries across consecutive lines. Look at short windows for
    # the strong fake verification markers, but do not double-report a
    # line that already produced a single-line finding.
    $strong = '(?is)(conhost(\.exe)?\b.*--headless|--headless.*\b(powershell|pwsh)\b|i am not a robot\s*-\s*cloudflare id|starting cloudflare verification)'
    $lineMarker = '(?i)(conhost|--headless|cloudflare|attrib|currentversion\\run)'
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
        # marker and the lines they continue on belong to the paste.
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
# Rules that are not here are evidence or status (Prefetch, BAM, event logs,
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
    'DISCORD-PACKAGE'        = @('RepairPackage', 'Fix')
    'DISCORD-UPDATER'        = @('RepairUpdater', 'Review')
    'DISCORD-PROGRAM'        = @('Quarantine', 'Auto')
    'DISCORD-APP-FOLDER'     = @('Quarantine', 'Auto')
    'DISCORD-ARCHIVE'        = @('Quarantine', 'Auto')
    'DISCORD-MODULE'         = @('Quarantine', 'Fix')
    'STARTUP-STEALER'        = @('Quarantine', 'Fix')
    'STARTUP-TRIO'           = @('Quarantine', 'Fix')
    'GAME-KIT'               = @('Quarantine', 'Fix')
    'GAME-TWIN'              = @('Quarantine', 'Auto')
    'GAME-LEFTOVER'          = @('Quarantine', 'Auto')
    'GAME-DROPPER'           = @('Quarantine', 'Auto')
    'GAME-PROJECT'           = @('Quarantine', 'Fix')
    'GAME-PROCESS'           = @('StopProcess', 'Fix')
    'GAME-MSBUILD'           = @('StopProcess', 'Auto')
    'AFTER-FOLDER'           = @('Quarantine', 'Auto')
    'AFTER-PROCESS'          = @('StopProcess', 'Fix')
    'AFTER-HOST'             = @('RemoveKey', 'Fix')
    'AFTER-POLICY'           = @('RemoveValue', 'Auto')
    'AFTER-DNS'              = @('FlushDns', 'Trace')
    'FAKE-GAME'              = @('Quarantine', 'Fix')
    'ORIGIN-DOWNLOAD'        = @('Quarantine', 'Review')
    'WALLET-ORDERS'          = @('Quarantine', 'Fix')
    'WALLET-ARCHIVE'         = @('Quarantine', 'Auto')
    'WALLET-START'           = @('Quarantine', 'Auto')
    'WALLET-DLL'             = @('Quarantine', 'Fix')
    'RUN-IMPOSTOR'           = @('RemoveValue', 'Auto')
    'TASK-IMPOSTOR'          = @('UnregisterTask', 'Fix')
    'IMPOSTOR-PROGRAM'       = @('Quarantine', 'Fix')
    'IMPOSTOR-PROCESS'       = @('StopProcess', 'Fix')
    'JAVA-PROCESS'           = @('StopProcess', 'Fix')
    'JAVA-DISGUISED'         = @('Quarantine', 'Fix')
    'PROGRAM-BLOCKED'        = @('RemoveValue', 'Auto')
    'DESKTOP-LOCKED'         = @('RemoveValue', 'Auto')
    'STOLEN-DATA'            = @('Quarantine', 'Auto')
    'STEALER-LEFTOVER'       = @('Quarantine', 'Fix')
    'SHELL-HANDLER'          = @('RemoveKey', 'Fix')
    'WINDIR-OVERRIDE'        = @('RemoveValue', 'Fix')
    'EDITOR-EXTENSION'       = @('Quarantine', 'Fix')
    'BROWSER-EXT-FAMILY'     = @('Quarantine', 'Fix')
    'BROWSER-EXT-UNPACKED'   = @('Quarantine', 'Review')
    'BROWSER-FORCED-EXT'     = @('RemoveForcedExtension', 'Auto')
    'BROWSER-LAUNCH-FLAG'    = @('RepairShortcut', 'Auto')
    'SOURCE-VCXPROJ'         = @('RepairProject', 'Fix')
    'SOURCE-IMGUI'           = @('Quarantine', 'Review')
    'SOURCE-SDK'             = @('Quarantine', 'Review')
    'RUN-VALUE-REVIEW'       = @('RemoveValue', 'Review')
    'LOGON-HOOK'             = @('RemoveValue', 'Auto')
    'POLICY-SCRIPT'          = @('RemovePolicyScript', 'Auto')
    'TASK-REVIEW'            = @('UnregisterTask', 'Review')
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
    'C2-CONNECTION'          = @('StopProcess', 'Fix')
    'RUNMRU'                 = @('RemoveValue', 'Trace')
    'FILEFIX'                = @('RemoveValue', 'Trace')
    'PSHISTORY'              = @('RemoveHistoryLine', 'Trace')
    'C2-DNS'                 = @('FlushDns', 'Trace')
    'EXT-DNS'                = @('FlushDns', 'Trace')
    'GAME-DNS'               = @('FlushDns', 'Trace')
    'DEFENDER-ALLOWED'       = @('RemoveAllowedThreat', 'Fix')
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
    'RepairPackage'         = 'make Discord start index.js again'
    'RepairUpdater'         = 'remove the update address and keep the other settings'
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
    'RemoveAllowedThreat'   = 'take the permission back so Defender blocks it again'
    'RestoreDefenderCloud'  = 'turn cloud protection and safe sample submission back on'
}

# Persistence and processes go first, so nothing is started again or holds a
# file open while the files are moved.
$script:RemedyOrder = @(
    'StopProcess', 'DisableService', 'UnregisterTask', 'RemoveWmiConsumer', 'RemoveForcedExtension',
    'RemoveValue', 'RemoveKey', 'SetValue', 'RemovePolicyScript', 'Quarantine', 'RepairDiscord',
    'RepairPackage', 'RepairUpdater',
    'RepairProject', 'RepairShortcut', 'RemoveHostsLine', 'RemoveHistoryLine',
    'FlushDns', 'ClearClipboard', 'EnableDefender',
    'RemoveExclusion', 'RemoveAllowedThreat', 'RestoreDefenderCloud'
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
        $folders += Get-UserFolder $name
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
        'RemoveAllowedThreat' { if (-not $info.Value) { return $null } }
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

function Set-AllowedThreat {
    param([long]$Id, [switch]$Remove)
    if ($Remove) { Remove-MpPreference -ThreatIDDefaultAction_Ids $Id -ErrorAction Stop }
    else { Add-MpPreference -ThreatIDDefaultAction_Ids $Id -ThreatIDDefaultAction_Actions Allow -Force -ErrorAction Stop }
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
    } elseif ($record.Kind -eq 'Allowed' -and [string]$record.Value -match '^\d{1,12}$') {
        Set-AllowedThreat -Id ([long]$record.Value)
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
        @('(?i)\\DiscordDevelopment\\', 'DiscordDevelopment'), @('(?i)\\Discord\\', 'Discord'),
        @('(?i)\\exodus\\app-', 'Exodus'), @('(?i)\\Programs\\atomic\\', 'Atomic Wallet'),
        @('(?i)\\\.vscode\\', 'Code'), @('(?i)\\\.vscode-insiders\\', 'Code - Insiders'), @('(?i)\\\.cursor\\', 'Cursor'),
        @('(?i)\\\.windsurf\\', 'Windsurf'), @('(?i)\\\.antigravity\\', 'Antigravity'), @('(?i)\\\.positron\\', 'Positron')
    )
    foreach ($target in $Targets) {
        if (@('Quarantine', 'RepairDiscord', 'RepairPackage', 'RepairUpdater') -notcontains $target.Action) { continue }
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
    $forceable = @('chrome', 'msedge', 'brave', 'vivaldi', 'firefox', 'Discord', 'DiscordPTB', 'DiscordCanary', 'DiscordDevelopment', 'Exodus', 'Atomic Wallet')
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

function Get-WmiNameFilter {
    param([string]$Name)
    return ("Name='{0}'" -f $Name.Replace('\', '\\').Replace("'", "\'"))
}

function Split-WmiBinding {
    param([object[]]$Bindings, [string]$Name)

    # The bindings of one consumer, and the filters nobody else needs.
    $mine = @($Bindings | Where-Object { $_ -and [string]$_.Consumer.Name -eq $Name })
    $others = @($Bindings | Where-Object { $_ -and [string]$_.Consumer.Name -ne $Name } | ForEach-Object { [string]$_.Filter.Name })
    $filters = @($mine | ForEach-Object { [string]$_.Filter.Name } | Where-Object { $_ -and $others -notcontains $_ } | Select-Object -Unique)
    return [pscustomobject]@{ Mine = $mine; Filters = $filters }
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
        $consumer = Get-CimInstance -Namespace 'root/subscription' -ClassName $Class -Filter (Get-WmiNameFilter $Name) -ErrorAction Stop
        foreach ($property in $consumer.CimInstanceProperties) {
            if ($property.Name -in @('CimClass', 'CimInstanceProperties', 'CimSystemProperties')) { continue }
            $lines.Add(('{0}: {1}' -f $property.Name, $property.Value))
        }
        $bindings = @(Get-CimInstance -Namespace 'root/subscription' -ClassName '__FilterToConsumerBinding' -ErrorAction Stop)
        foreach ($trigger in (Split-WmiBinding -Bindings $bindings -Name $Name).Filters) {
            $wake = Get-CimInstance -Namespace 'root/subscription' -ClassName '__EventFilter' -Filter (Get-WmiNameFilter $trigger) -ErrorAction Stop
            $lines.Add('Filter: {0}' -f $trigger)
            $lines.Add('Query : {0}' -f $wake.Query)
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

            'RepairPackage' {
                $backup = Edit-FileText -Path $Finding.Target -Edit {
                    param($text)
                    [regex]::Replace($text, '(?i)("main"\s*:\s*)"[^"]*"', '$1"index.js"')
                }
                Set-RepairResult -Result $result -Original $Finding.Target -Backup $backup
            }

            'RepairUpdater' {
                $backup = Edit-FileText -Path $Finding.Target -Edit { param($text) Remove-UpdateAddress -Text $text }
                Set-RepairResult -Result $result -Original $Finding.Target -Backup $backup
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

            'RemoveAllowedThreat' {
                $result.Kind = 'DefenderSetting'
                $result.Backup = Save-DefenderRecord @{ Kind = 'Allowed'; Value = [string]$data.Value }
                $result.Sha256 = Get-FileSha256 $result.Backup
                Set-AllowedThreat -Id ([long]$data.Value) -Remove
                $result.Result = 'removed'
            }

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
                $filter = Get-WmiNameFilter $name

                $result.Backup = Export-WmiConsumer -Name $name -Class $class

                $consumer = Get-CimInstance -Namespace 'root/subscription' -ClassName $class -Filter $filter -ErrorAction Stop

                # What wakes the consumer has a name of its own. It goes too,
                # unless another consumer still waits for it.
                $bindings = @(Get-CimInstance -Namespace 'root/subscription' -ClassName '__FilterToConsumerBinding' -ErrorAction SilentlyContinue)
                $split = Split-WmiBinding -Bindings $bindings -Name $name
                foreach ($binding in $split.Mine) { try { Remove-CimInstance -InputObject $binding -ErrorAction Stop } catch { } }

                Remove-CimInstance -InputObject $consumer -ErrorAction Stop

                foreach ($trigger in $split.Filters) {
                    try {
                        Get-CimInstance -Namespace 'root/subscription' -ClassName '__EventFilter' -Filter (Get-WmiNameFilter $trigger) -ErrorAction Stop |
                            Remove-CimInstance -ErrorAction SilentlyContinue
                    } catch { }
                }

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
    $lines.Add('It sees this folder and offers to put everything back.')
    $lines.Add('Restore checks each backup against the SHA-256 in manifest.csv and refuses')
    $lines.Add('anything that changed since then. Stopped processes are not started again.')
    $lines.Add('')
    $lines.Add('If you are sure this is malware, choose "Delete backup" in the tool. That')
    $lines.Add('is permanent, and it deletes this whole folder.')
    $lines.Add('')
    $lines.Add('account-recovery.html, one folder up, is the checklist for your accounts.')
    $lines.Add('It is written after an infection was removed, or when you ask for it.')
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
    $problems = New-Object System.Collections.Generic.List[object]

    # Last change first. A file that was repaired twice goes back step by step.
    [Array]::Reverse($rows)

    foreach ($row in $rows) {
        Send-UiEvent 'Restore' (Format-ShortPath $row.Original)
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
            $problems.Add([pscustomobject]@{ Place = (Format-ShortPath $row.Original); Note = $_.Exception.Message })
            $failed++
        }
    }
    $script:RestoreResult = [pscustomobject]@{ Restored = $restored; Kept = $kept; Failed = $failed; Lines = $problems.ToArray() }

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

        $position = 0
        foreach ($name in $Checks) {
            $position++
            Send-UiEvent 'Verify' @{ Name = ('{0} of {1}' -f $position, $Checks.Count); Share = ($position / $Checks.Count) }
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

function Get-ActionText {
    param($Result)

    # The same result in the words of the window.
    $words = @{
        quarantined = 'Moved to the backup'; removed = 'Removed'; unregistered = 'Task removed'; cleared = 'Cleared'
        repaired = 'Repaired'; stopped = 'Stopped'; disabled = 'Turned off'; enabled = 'Turned back on'; covered = 'Already done'
    }
    $title = $words[[string]$Result.Result]
    $good = [bool]$title
    if (-not $good) { $title = 'Could not finish' }
    return [pscustomobject]@{ Title = $title; Place = (Format-ShortPath $Result.Original); Note = [string]$Result.Note; Good = $good }
}

function Write-ActionLine {
    param($Result)

    Send-UiEvent 'Action' (Get-ActionText $Result)
    if (@('failed', 'skipped') -contains $Result.Result) {
        Write-Host ('   [FAILED] {0}' -f (Format-ShortPath $Result.Original)) -ForegroundColor Red
        if ($Result.Note) { Write-Host ('            {0}' -f $Result.Note) -ForegroundColor DarkGray }
        return
    }
    Write-Host ('   [{0}] {1}' -f $Result.Result.ToUpperInvariant(), (Format-ShortPath $Result.Original)) -ForegroundColor Green
    if ($Result.Note) { Write-Host ('            {0}' -f $Result.Note) -ForegroundColor DarkGray }
}

function Invoke-Repair {
    param([object[]]$Accepted)

    # Everything between the last question and the report. The window and the
    # text version both end up here, with the items the user agreed to.
    $first = $script:Actions.Count
    $apps = @(Get-AffectedApps -Targets $Accepted)
    if ($apps.Count -gt 0) {
        $question = 'Some files are in use by {0}. Close it now? Save your work first.' -f ($apps -join ', ')
        if ((Get-Answer $question) -eq 'Y') { Close-AffectedApps -Names $apps }
    }

    Ensure-Quarantine

    $infection = @($Accepted | Where-Object { (Get-FindingTier $_) -eq 'Fix' -and $_.Action -ne 'ClearClipboard' })
    if ($infection.Count -gt 0) {
        if ($script:IsAdmin) {
            Set-C2Firewall
        } else {
            Write-InfoLine 'No administrator rights, so the firewall block was skipped.' 'DarkGray'
        }
    }

    Write-Section 'Removing and repairing'

    foreach ($target in @(Get-OrderedTargets -Targets $Accepted)) {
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

    $mine = @($script:Actions | Select-Object -Skip $first)
    $handled = @($mine | Where-Object { $script:DoneResults -contains $_.Result }).Count
    $reinstall = @('DISCORD-ARCHIVE', 'DISCORD-MODULE', 'DISCORD-PROGRAM')
    $guide = ''
    if ($infection.Count -gt 0 -and $handled -gt 0) { $guide = Write-RecoveryGuide -Infected }

    return [pscustomobject]@{
        Handled   = $handled
        Infected  = ($infection.Count -gt 0)
        Clean     = [bool]$verification.Clean
        High      = [int]$verification.High
        Checks    = [int]$verification.Checks
        Remaining = @($verification.Remaining | ForEach-Object { $_ })
        Reinstall = (@($script:Actions | Where-Object { $reinstall -contains $_.Rule -and $_.Result -eq 'quarantined' }).Count -gt 0)
        Wallet    = (Test-WalletChanged)
        Folder    = $script:QuarantineDir
        Report    = (Join-Path $script:QuarantineDir 'report.html')
        Guide     = $guide
        Lines     = @($mine | ForEach-Object { Get-ActionText $_ })
    }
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

    $outcome = Invoke-Repair -Accepted $accepted
    $handled = $outcome.Handled
    if ($handled -eq 0) {
        Write-Host ''
        Write-InfoLine 'Nothing could be handled. Reboot and run the tool again.' 'Yellow'
        return
    }

    $clearedClipboard = @($script:Actions | Where-Object { $_.Kind -eq 'Clipboard' }).Count -gt 0

    # Passwords are only at risk after an infection, not after a stray trace.
    if ($outcome.Infected) { Write-NextSteps -Removed $handled -Path $outcome.Guide }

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
    $caught      = Get-CaughtDate $script:Findings

    if ($high -gt 0) {
        if ($activeHigh -gt 0) {
            Write-Host '   The high findings are the infection. Say yes below to remove and repair them, then reboot.' -ForegroundColor Red
            if ($high -gt $activeHigh) {
                Write-Host ('   {0} high finding(s) have no safe automatic fix. Read the note under each one.' -f ($high - $activeHigh)) -ForegroundColor Yellow
            }
            if ($script:InfectionStart) { Write-Host ('   The malware got in on {0}.' -f (Get-DateText $script:InfectionStart -Time)) -ForegroundColor Yellow }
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
        if ($caught) {
            Write-Host ('   Windows Defender caught a password stealer here on {0}.' -f (Get-DateText $caught)) -ForegroundColor Yellow
            Write-Host '   If it ran before that, your logins are stolen, even on a clean PC. Save your accounts below.' -ForegroundColor Yellow
        }
        if ($otherMedium -gt 0) {
            Write-Host '   Nothing conclusive. The medium findings could be yours, so I ask about each one.' -ForegroundColor Yellow
        } elseif ($low -gt 0 -and -not $caught) {
            Write-Host '   No active infection. The low findings are traces of execution.' -ForegroundColor Green
        } elseif ($clipboard -eq 0 -and -not $caught) {
            Write-Host '   No active infection. The notes above are context.' -ForegroundColor Green
        }
    }
}

function Get-CaughtDate {
    param([object[]]$Findings)

    # When Defender first caught a stealer on this PC, or nothing.
    $dates = @($Findings | Where-Object { $_ -and $_.Rule -eq 'DEFENDER-HISTORY' -and $_.Data.When } | ForEach-Object { $_.Data.When } | Sort-Object)
    if ($dates.Count -gt 0) { return $dates[0] }
    return $null
}

function Write-NextSteps {
    param([int]$Removed, [string]$Path = '')

    if ($Removed -le 0) { return }

    Write-Section 'After the cleanup'
    Write-Host '   1. Reboot.' -ForegroundColor White
    Write-Host '   2. Run the tool again. The high findings should be gone.' -ForegroundColor White
    $reinstall = @('DISCORD-ARCHIVE', 'DISCORD-MODULE', 'DISCORD-PROGRAM')
    if (@($script:Actions | Where-Object { $reinstall -contains $_.Rule -and $_.Result -eq 'quarantined' }).Count -gt 0) {
        Write-Host '      Reinstall Discord from discord.com. A part of it was replaced' -ForegroundColor White
        Write-Host '      by the malware and is now in quarantine.' -ForegroundColor White
    }
    if (Test-WalletChanged) {
        Write-Host '      A crypto wallet program was changed to steal its recovery phrase.' -ForegroundColor Red
        Write-Host '      Make a new wallet on a clean device and move the funds first.' -ForegroundColor Red
    }
    Write-Host '   3. Change passwords from a different device: email first,' -ForegroundColor White
    Write-Host '      then Discord (password, 2FA, Devices, remove all sessions),' -ForegroundColor White
    Write-Host '      then the other accounts in the recovery checklist.' -ForegroundColor White
    Write-Host '   4. On Discord, open Settings, Content & Social, Ignored accounts.' -ForegroundColor White
    Write-Host '      The spam bot hides your friends there so you miss their warnings.' -ForegroundColor White
    Write-Host ''
    Write-Host '   Removing the file does not log the attacker out. A password change' -ForegroundColor DarkGray
    Write-Host '   does not end an open session. Revoking the sessions is the step' -ForegroundColor DarkGray
    Write-Host '   that matters.' -ForegroundColor DarkGray

    if ($Path) {
        Write-Host ''
        Write-InfoLine ('Recovery checklist for this PC: ' + $Path) 'Green'
        Write-InfoLine 'It stays there when you delete the quarantine folder.' 'DarkGray'
    }
}

#endregion

#region account recovery

function Get-AccountExposure {
    param(
        [string]$LocalAppData = $env:LOCALAPPDATA,
        [string]$AppData = $env:APPDATA,
        [string[]]$SteamFolders = $null
    )

    # Lists the places the stealers behind this spam read, when they exist on
    # this PC. Only names of folders and files are looked at. Nothing is
    # opened, so no password, cookie or token is ever read here.
    $list = New-Object System.Collections.Generic.List[object]
    $add = {
        param($group, $name, $detail)
        $list.Add([pscustomobject]@{ Group = $group; Name = $name; Detail = $detail })
    }

    $wallets = @{
        'nkbihfbeogaeaoehlefnkodbefgpgknn' = 'MetaMask'
        'ejbalbakoplchlghecdalmeeeajnimhm' = 'MetaMask'
        'bfnaelmomeimhlpmgjnjophhpkkoljpa' = 'Phantom'
        'hnfanknocfeofbddgcijnmhnfnkdnaad' = 'Coinbase Wallet'
        'egjidjbpglichdcondbcbdnbeeppgdph' = 'Trust Wallet'
        'fhbohimaelbohpjbbldcngcnapndodjp' = 'Binance Wallet'
        'aholpfdialjgjfhomihkjbmgjidlcdno' = 'Exodus'
    }

    $browsers = @()
    if ($LocalAppData) {
        $browsers += , @('Google Chrome', (Join-Path $LocalAppData 'Google\Chrome\User Data'))
        $browsers += , @('Microsoft Edge', (Join-Path $LocalAppData 'Microsoft\Edge\User Data'))
        $browsers += , @('Brave', (Join-Path $LocalAppData 'BraveSoftware\Brave-Browser\User Data'))
        $browsers += , @('Vivaldi', (Join-Path $LocalAppData 'Vivaldi\User Data'))
        $browsers += , @('Yandex Browser', (Join-Path $LocalAppData 'Yandex\YandexBrowser\User Data'))
    }
    if ($AppData) {
        $browsers += , @('Opera', (Join-Path $AppData 'Opera Software\Opera Stable'))
        $browsers += , @('Opera GX', (Join-Path $AppData 'Opera Software\Opera GX Stable'))
    }
    foreach ($browser in $browsers) {
        if (-not (Test-Path -LiteralPath $browser[1])) { continue }
        $profiles = @($browser[1]) + @(Get-ChildItem -LiteralPath $browser[1] -Directory -ErrorAction SilentlyContinue | ForEach-Object { $_.FullName })
        $profiles = @($profiles | Where-Object { Test-Path -LiteralPath (Join-Path $_ 'Login Data') })
        if ($profiles.Count -eq 0) { continue }
        & $add 'Browser' $browser[0] ('{0} profile(s): saved passwords, and every site you were signed in to' -f $profiles.Count)
        $found = @()
        foreach ($folder in $profiles) {
            foreach ($id in $wallets.Keys) {
                if ((Test-Path -LiteralPath (Join-Path $folder ('Extensions\' + $id))) -or
                    (Test-Path -LiteralPath (Join-Path $folder ('Local Extension Settings\' + $id)))) { $found += $wallets[$id] }
            }
        }
        foreach ($name in @($found | Sort-Object -Unique)) { & $add 'Wallet' $name ('extension in {0}' -f $browser[0]) }
    }
    if ($AppData) {
        $firefox = Join-Path $AppData 'Mozilla\Firefox\Profiles'
        $count = @(Get-ChildItem -LiteralPath $firefox -Directory -ErrorAction SilentlyContinue |
            Where-Object { (Test-Path -LiteralPath (Join-Path $_.FullName 'logins.json')) -or (Test-Path -LiteralPath (Join-Path $_.FullName 'cookies.sqlite')) }).Count
        if ($count -gt 0) { & $add 'Browser' 'Mozilla Firefox' ('{0} profile(s): saved passwords, and every site you were signed in to' -f $count) }

        foreach ($pair in @(@('Discord', 'discord'), @('Discord PTB', 'discordptb'), @('Discord Canary', 'discordcanary'))) {
            if (Test-Path -LiteralPath (Join-Path $AppData ($pair[1] + '\Local Storage\leveldb'))) { & $add 'Discord' $pair[0] 'the token that keeps the account signed in' }
        }
        $apps = @(
            @('Chat', 'Telegram', 'Telegram Desktop\tdata', 'the open session'),
            @('Games', 'Minecraft', '.minecraft\launcher_accounts.json', 'the launcher session'),
            @('Games', 'Minecraft', '.minecraft\launcher_accounts_microsoft_store.json', 'the launcher session'),
            @('Wallet', 'Exodus', 'Exodus\exodus.wallet', 'the wallet files'),
            @('Wallet', 'Atomic Wallet', 'atomic\Local Storage\leveldb', 'the wallet files'),
            @('Wallet', 'Electrum', 'Electrum\wallets', 'the wallet files'),
            @('Wallet', 'Bitcoin Core', 'Bitcoin\wallets', 'the wallet files'),
            @('Wallet', 'Guarda', 'Guarda\Local Storage\leveldb', 'the wallet files'),
            @('Wallet', 'Coinomi', 'Coinomi\Coinomi\wallets', 'the wallet files')
        )
        foreach ($app in $apps) {
            if (Test-Path -LiteralPath (Join-Path $AppData $app[2])) { & $add $app[0] $app[1] $app[3] }
        }
    }
    if ($LocalAppData -and (Test-Path -LiteralPath (Join-Path $LocalAppData 'Roblox\LocalStorage\RobloxCookies.dat'))) {
        & $add 'Games' 'Roblox' 'the cookie that keeps the account signed in'
    }

    if ($null -eq $SteamFolders) {
        $SteamFolders = @()
        try { $SteamFolders += [string](Get-Item -LiteralPath 'HKCU:\Software\Valve\Steam' -ErrorAction Stop).GetValue('SteamPath') } catch { }
        if (${env:ProgramFiles(x86)}) { $SteamFolders += (Join-Path ${env:ProgramFiles(x86)} 'Steam') }
    }
    foreach ($folder in $SteamFolders) {
        if ($folder -and (Test-Path -LiteralPath (Join-Path $folder 'config\loginusers.vdf'))) { & $add 'Games' 'Steam' 'the session files'; break }
    }

    # Two files or two browsers can point at the same thing.
    $seen = @{}
    foreach ($item in $list) {
        $key = $item.Group + '|' + $item.Name + '|' + $item.Detail
        if (-not $seen.ContainsKey($key)) { $seen[$key] = $true; $item }
    }
}

function Test-WalletChanged {
    return (@($script:Findings | Where-Object { $_.Severity -eq 'High' -and ($_.Rule -like 'WALLET-*' -or $_.Target -like '*\SquirrelInteractive.bin') }).Count -gt 0)
}

$script:PageCss = @'
* { box-sizing: border-box; }
:root { color-scheme: light dark; --page: #FFFDF5; --card: #FFFFFF; --text: #16130B; --muted: #5C5746; --line: #E4DEC8; --chip: #F3EDD8; --plate: #FFD400; --ink: #16130B; --red: #B81C16; --ok: #0F6B33; }
@media (prefers-color-scheme: dark) { :root { --page: #16130B; --card: #221E13; --text: #FFF9E3; --muted: #BDB59B; --line: #3A3424; --chip: #312B1B; --red: #FF8F86; --ok: #58D98C; } }
body { margin: 0; background: var(--page); color: var(--text); font: 16px/1.55 "Segoe UI", system-ui, Roboto, Arial, sans-serif; }
h1, h2, h3, .brand, .num { font-family: Bahnschrift, "DIN Alternate", "Segoe UI", Roboto, Arial, sans-serif; }
.plate { background: var(--plate); color: var(--ink); padding: 10px; }
.plate.red { --plate: #D3221B; --ink: #FFFFFF; }
.plate.green { --plate: #23C063; }
.sign { border: 3px solid var(--ink); border-radius: 16px; padding: 18px 24px 26px; }
.inner { max-width: 900px; margin: 0 auto; }
.brand { display: flex; align-items: center; gap: 10px; margin: 0; font-size: 17px; font-weight: 700; }
.brand span { font-weight: 400; opacity: .75; }
.logo { width: 38px; height: 38px; flex: none; }
.plate h1 { margin: 26px 0 0; font-size: clamp(38px, 8vw, 68px); font-weight: 700; font-stretch: condensed; line-height: .96; letter-spacing: -.01em; text-wrap: balance; }
.plate .lead { margin: 12px 0 0; font-size: 17px; max-width: 60ch; }
.plate .sub { margin: 14px 0 0; font-size: 13.5px; opacity: .8; overflow-wrap: anywhere; }
'@

function Get-RecoverySteps {
    param([object[]]$Exposure = @(), [switch]$Infected, [switch]$WalletChanged, $Since = $null, $Caught = $null)

    $names = @($Exposure | ForEach-Object { $_.Name })
    $groups = @($Exposure | ForEach-Object { $_.Group })
    $step = { param($title, $lines) [pscustomobject]@{ Title = $title; Lines = @($lines) } }

    $clean = @('Reboot and run the tool again until nothing high is left. A password typed on an infected PC is stolen again.')
    if (-not $Infected) { $clean = @('This scan did not remove an infection. The account can still be stolen: the theft may have happened days ago, on another PC, through a fake login page or through a QR code you approved.') }
    if (-not $Infected -and $Caught) { $clean = @(('Windows Defender caught a password stealer on this PC on {0}. The PC looks clean now, but every password and login that was on it that day can be stolen.' -f (Get-DateText $Caught))) }
    if ($Infected -and $Since) { $clean += 'The malware got in on {0}. Every password that was saved on this PC that day, and everything typed on it since, is known to the thief.' -f (Get-DateText $Since) }
    & $step 'Start from a clean place' ($clean + 'Do the steps below on a different device, such as your phone.')

    if ($WalletChanged) {
        & $step 'Your crypto wallet, right now' @(
            'A wallet program on this PC was changed to steal its recovery phrase. If you unlocked it since then, the thief has the phrase and the password.',
            'On a clean device, make a new wallet with a new recovery phrase and move the funds there. Do this before the other steps.',
            'Do not open the old wallet on this PC, and never type a recovery phrase into a website or a chat, whoever asks.',
            'Install the wallet again only from its official site.')
    }

    & $step 'Email first' @(
        'Change the password of the mailbox that belongs to your Discord account and sign out its other sessions.',
        'Delete forwarding addresses and mail rules you did not create. They hide the warnings Discord sends.',
        'If the attacker changed the address of your Discord account, look for the message from Discord in the old mailbox, also in spam. Its undo link works for 48 hours. A real one starts with https://discord.com/wasntme/')
    & $step 'Discord' @(
        'Change the password. Use one you have never used before.',
        'Settings, Devices: sign out every device you do not know. If in doubt, sign out all of them.',
        'Settings, Authorized Apps: remove every app you do not know.',
        'Turn two-factor authentication on. If it was on already, make new backup codes, because the old ones may be stolen.',
        'Settings, Content & Social, Ignored accounts: put your friends back. The spam bot ignores them so that you do not see their warnings.',
        'If you own or moderate servers, look for new webhooks, bots and roles.',
        'Never approve a login or scan a QR code that somebody sent you.')
    & $step 'Tell people' @(
        'Warn your friends somewhere else that the MrBeast message was not from you, and delete the ones you can still see.',
        'If you cannot get in, write to Discord at https://dis.gd/hackedaccount. Discord never offers help in a direct message.')

    if ($groups -contains 'Browser') {
        & $step 'Passwords saved in the browser' @(
            ('Found on this PC: {0}.' -f (@($Exposure | Where-Object { $_.Group -eq 'Browser' } | ForEach-Object { $_.Name }) -join ', ')),
            'Change every password that was saved there, starting with bank, shops and social media.',
            'On each important site use "sign out of all devices". A stolen cookie keeps working after a password change on some sites.',
            'Call your bank if a card was saved in the browser.')
    }
    if ($groups -contains 'Wallet') {
        & $step 'Crypto wallets' @(
            ('Found on this PC: {0}.' -f (@($Exposure | Where-Object { $_.Group -eq 'Wallet' } | ForEach-Object { $_.Name } | Sort-Object -Unique) -join ', ')),
            'Do this today. Make a new wallet with a new recovery phrase on a clean device and move the funds there. A new password on the old wallet does not help.')
    }
    $other = @()
    if ($names -contains 'Steam') { $other += 'Steam: change the password, then Steam Guard, Manage, "Deauthorize all devices". Delete an API key you did not make.' }
    if ($names -contains 'Roblox') { $other += 'Roblox: change the password, then Settings, Security, "Log out of all other sessions".' }
    if ($names -contains 'Minecraft') { $other += 'Minecraft: change the password of the Microsoft account and use "Sign me out" on its security page.' }
    if ($names -contains 'Telegram') { $other += 'Telegram: Settings, Devices, "Terminate all other sessions", then set a two-step password.' }
    if ($other.Count -gt 0) { & $step 'Games and chat on this PC' $other }

    & $step 'A day later' @(
        'Check Devices and Authorized Apps on Discord once more. If a new spam message was sent after all of this, the attacker still has a way in: start again with the first step.')
}

function New-RecoveryHtml {
    param([object[]]$Exposure = @(), [switch]$Infected, [switch]$WalletChanged, $Since = $null, $Caught = $null)

    $css = $script:PageCss + @'
main { max-width: 760px; margin: 0 auto; padding: 22px 20px 40px; }
h2 { display: flex; align-items: center; gap: 12px; margin: 0 0 8px; font-size: 22px; }
h2 b { display: inline-grid; place-items: center; width: 34px; height: 34px; flex: none; border-radius: 50%; background: #FFD400; color: #16130B; font-size: 18px; }
p { margin: 0 0 14px; }
.muted { color: var(--muted); font-size: 14px; }
section { background: var(--card); border: 2px solid var(--line); border-radius: 14px; padding: 18px 20px; margin: 0 0 14px; }
label { display: flex; gap: 12px; padding: 6px 0; overflow-wrap: anywhere; cursor: pointer; }
input { flex: none; width: 20px; height: 20px; margin: 3px 0 0; accent-color: #16130B; }
@media (prefers-color-scheme: dark) { input { accent-color: #FFD400; } }
input:checked + span { color: var(--muted); text-decoration: line-through; }
table { width: 100%; border-collapse: collapse; font-size: 14px; }
td { padding: 7px 8px 7px 0; border-top: 1px solid var(--line); vertical-align: top; overflow-wrap: anywhere; }
@media print { body, .plate { background: #fff; color: #000; } section { break-inside: avoid; } }
'@

    $html = New-Object Text.StringBuilder
    foreach ($line in @('<!doctype html>', '<html lang="en">', '<head>', '<meta charset="utf-8">',
            '<meta name="viewport" content="width=device-width, initial-scale=1">', '<title>Account recovery checklist</title>',
            '<style>', $css, '</style>', '</head>', '<body>', '<header class="plate"><div class="sign"><div class="inner">')) { [void]$html.AppendLine($line) }
    [void]$html.AppendLine('<p class="brand">' + $script:LogoSvg + 'MrBeast Discord Scam Remover <span>' + $script:Version + '</span></p>')
    [void]$html.AppendLine('<h1>Get your accounts back</h1>')
    [void]$html.AppendLine('<p class="lead">Print it or send it to your phone, then work from top to bottom.</p>')
    [void]$html.AppendLine('<p class="sub">Made on this PC on ' + (Get-Date).ToString('yyyy-MM-dd HH:mm') + '</p>')
    [void]$html.AppendLine('</div></div></header><main>')

    $number = 0
    foreach ($step in @(Get-RecoverySteps -Exposure $Exposure -Infected:$Infected -WalletChanged:$WalletChanged -Since $Since -Caught $Caught)) {
        $number++
        [void]$html.AppendLine('<section><h2><b>' + $number + '</b>' + (ConvertTo-HtmlText $step.Title) + '</h2>')
        foreach ($line in $step.Lines) { [void]$html.AppendLine('<label><input type="checkbox"><span>' + (ConvertTo-HtmlText $line) + '</span></label>') }
        [void]$html.AppendLine('</section>')
    }

    if ($Exposure.Count -gt 0) {
        [void]$html.AppendLine('<section><h2>What this malware could read here</h2><table>')
        foreach ($item in $Exposure) {
            [void]$html.AppendLine('<tr><td>' + (ConvertTo-HtmlText $item.Group) + '</td><td><strong>' + (ConvertTo-HtmlText $item.Name) + '</strong></td><td>' + (ConvertTo-HtmlText $item.Detail) + '</td></tr>')
        }
        [void]$html.AppendLine('</table></section>')
    }
    [void]$html.AppendLine('<p class="muted">The tool only looked whether these programs are installed. It opened none of their files. This page has no scripts, loads nothing and was not uploaded. It names programs on this PC, so do not post it in public.</p>')
    foreach ($line in @('</main>', '</body>', '</html>')) { [void]$html.AppendLine($line) }
    return $html.ToString()
}

function Write-RecoveryGuide {
    param([switch]$Infected)

    # Beside the quarantine folders, so it is still there after they are gone.
    try {
        if (-not (Test-Path -LiteralPath $script:QuarantineRoot)) { New-Item -ItemType Directory -Path $script:QuarantineRoot -Force -ErrorAction Stop | Out-Null }
        $path = Join-Path $script:QuarantineRoot 'account-recovery.html'
        $markup = New-RecoveryHtml -Exposure @(Get-AccountExposure) -Infected:$Infected -WalletChanged:(Test-WalletChanged) `
            -Since $script:InfectionStart -Caught (Get-CaughtDate $script:Findings)
        [IO.File]::WriteAllText($path, $markup, (New-Object Text.UTF8Encoding($false)))
        $script:RecoveryPath = $path
        return $path
    } catch { return '' }
}

function Show-RecoveryOffer {
    # An account can be hijacked while this PC is clean: through a QR code, a
    # fake login page or another computer. Those people need the steps too.
    if (-not $script:CanPrompt -or $script:RecoveryPath) { return }

    Write-Section 'Did your Discord account send the MrBeast message?'
    Write-InfoLine 'A clean PC does not mean a safe account. The checklist covers Discord, email and the programs on this PC.' 'Gray'
    $preset = 'N'
    if (Get-CaughtDate $script:Findings) { $preset = 'Y' }
    if ((Get-Answer 'Write a recovery checklist for this PC?' $preset) -ne 'Y') { return }
    $path = Write-RecoveryGuide
    if (-not $path) { Write-InfoLine 'Could not write the checklist.' 'Red'; return }
    Write-InfoLine ('Saved: ' + $path) 'Green'
    try { Start-Process -FilePath 'explorer.exe' -ArgumentList ('"{0}"' -f $path) -ErrorAction Stop } catch { }
}

#endregion

#region report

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
        $verdict = '{0} finding(s) were recorded, including {1} high-severity. {2} item(s) were handled: files quarantined, entries removed, changed files repaired, or a clipboard lure cleared. Nothing is gone for good until you delete the backup.' -f $total, $high, $handled
    } else {
        $verdict = '{0} finding(s) were recorded, including {1} high-severity. No automatic action was completed.' -f $total, $high
    }

    $statFailedClass = 'stat'
    if ($failed -gt 0) { $statFailedClass = 'stat bad' }

    $css = $script:PageCss + @'
.wrap { max-width: 940px; margin: 0 auto; padding: 22px 20px 40px; }
.grid { display: grid; grid-template-columns: repeat(4, minmax(0, 1fr)); gap: 12px; margin: 0 0 20px; }
.stat { background: var(--card); border: 2px solid var(--line); border-radius: 14px; padding: 14px 18px; }
.stat .num { display: block; font-size: 40px; font-weight: 700; line-height: 1; }
.stat .label { display: block; margin-top: 4px; color: var(--muted); font-size: 14px; }
.stat.high .num, .stat.bad .num { color: var(--red); }
.stat.ok .num { color: var(--ok); }
h2 { margin: 34px 0 10px; font-size: 26px; }
.verdict { margin: 0; font-size: 17px; }
.verdict p { margin: 0; }
.verdict .hint { margin-top: 6px; color: var(--muted); font-size: 14px; }
.panel, .about { background: var(--card); border: 2px solid var(--line); border-radius: 14px; overflow: hidden; }
.scroll { overflow-x: auto; }
table { width: 100%; border-collapse: collapse; font-size: 14px; }
th, td { text-align: left; vertical-align: top; padding: 11px 14px; border-bottom: 1px solid var(--line); }
th { background: var(--chip); color: var(--muted); font-size: 13px; font-weight: 600; }
tbody tr:last-child td { border-bottom: 0; }
code { font-family: Consolas, "Cascadia Mono", Menlo, monospace; font-size: 13px; overflow-wrap: anywhere; }
.path { display: block; margin: 10px 0 0; padding: 8px 12px; background: var(--chip); border-radius: 8px; word-break: break-word; }
.muted { color: var(--muted); font-size: 13px; }
.pill { display: inline-block; border-radius: 6px; padding: 2px 9px; font-size: 13px; font-weight: 700; white-space: nowrap; background: var(--chip); color: var(--text); }
.pill.high, .pill.bad { background: #D3221B; color: #fff; }
.pill.medium { background: #FFD400; color: #16130B; }
.pill.ok { background: #23C063; color: #16130B; }
.finding { background: var(--card); border: 2px solid var(--line); border-radius: 14px; padding: 16px 18px; margin: 0 0 12px; }
.finding-head { display: flex; flex-wrap: wrap; align-items: center; gap: 10px; }
.finding h3 { margin: 0; font-size: 18px; }
.finding .meta { margin: 8px 0 0; color: var(--muted); font-size: 13px; }
.finding .detail { margin: 9px 0 0; }
.finding .evidence { margin: 6px 0 0; color: var(--muted); font-size: 14px; }
.status { margin: 10px 0 0; font-size: 14px; font-weight: 600; }
.status.ok { color: var(--ok); }
.status.bad { color: var(--red); }
.status.review { color: var(--muted); }
.hash { margin: 8px 0 0; color: var(--muted); font-size: 13px; word-break: break-word; }
.empty { margin: 0; padding: 14px 18px; color: var(--muted); }
.verify-box { padding: 16px 18px; }
.verify-box p { margin: 0; }
.about { padding: 16px 18px; color: var(--muted); font-size: 14px; }
.about p { margin: 0 0 8px; }
.about p:last-child { margin-bottom: 0; }
footer { margin-top: 28px; color: var(--muted); font-size: 13px; }
@media (max-width: 640px) { .grid { grid-template-columns: repeat(2, minmax(0, 1fr)); } }
@media print { body, .plate { background: #fff; color: #000; } .stat, .finding, .panel { break-inside: avoid; } }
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
    # The colour is the answer, as in the window.
    $plate = 'plate'; $headline = 'What was found'
    if ($failed -gt 0 -or ($verification -and -not [bool]$verification.clean)) { $plate = 'plate red'; $headline = 'Not finished' }
    elseif ($verification -and [int]$verification.high_remaining -eq 0) { $plate = 'plate green'; $headline = 'All gone' }
    [void]$html.AppendLine('<header class="' + $plate + '"><div class="sign"><div class="inner">')
    [void]$html.AppendLine('  <p class="brand">' + $script:LogoSvg + 'MrBeast Discord Scam Remover <span>' + (ConvertTo-HtmlText $version) + '</span></p>')
    [void]$html.AppendLine('  <h1>' + $headline + '</h1>')
    [void]$html.AppendLine('  <p class="sub">Quarantine report &middot; ' + (ConvertTo-HtmlText $timestamp) + ' &middot; ' + (ConvertTo-HtmlText $machine) + ' &middot; ' + $role + ' &middot; run ' + (ConvertTo-HtmlText $runId) + '</p>')
    [void]$html.AppendLine('</div></div></header>')
    [void]$html.AppendLine('<main class="wrap">')
    [void]$html.AppendLine('  <section class="grid" aria-label="Summary">')
    [void]$html.AppendLine('    <div class="stat"><span class="num">' + $total + '</span><span class="label">Findings</span></div>')
    [void]$html.AppendLine('    <div class="stat high"><span class="num">' + $high + '</span><span class="label">High severity</span></div>')
    [void]$html.AppendLine('    <div class="stat ok"><span class="num">' + $handled + '</span><span class="label">Handled</span></div>')
    [void]$html.AppendLine('    <div class="' + $statFailedClass + '"><span class="num">' + $failed + '</span><span class="label">Failed</span></div>')
    [void]$html.AppendLine('  </section>')
    [void]$html.AppendLine('')
    [void]$html.AppendLine('  <div class="' + $verdictClass + '">')
    [void]$html.AppendLine('    <p>' + (ConvertTo-HtmlText $verdict) + '</p>')
    $start = [datetime]::MinValue
    if ([datetime]::TryParse([string]$Report['infection_start'], [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::None, [ref]$start)) {
        [void]$html.AppendLine('    <p><strong>The malware got in on ' + (Get-DateText $start -Time) + '.</strong> Passwords and logins that were on this PC since then can be stolen.</p>')
    }
    [void]$html.AppendLine('    <p class="hint">Everything is still in the backup folder until you choose to delete it.</p>')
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
    [void]$html.AppendLine('    <p>To undo the cleanup, open the tool again and choose "Put everything back". Files ending in <code>.quarantine</code> cannot run from that folder.</p>')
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

    $report['infection_start'] = ''
    if ($script:InfectionStart) { $report['infection_start'] = $script:InfectionStart.ToString('s') }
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

#region window

# The window is a face for the same engine. The engine runs in a second
# runspace, tells the window what it is doing through a queue, and waits when
# it needs an answer. Without WPF the text version further down does the job.

function Send-UiEvent {
    param([string]$Kind, $Data = $null)
    if ($script:Ui) { $script:Ui.Queue.Enqueue([pscustomobject]@{ Kind = $Kind; Data = $Data }) }
}

function Test-WindowSupport {
    if ($ExecutionContext.SessionState.LanguageMode -ne 'FullLanguage') { return $false }
    if ([Threading.Thread]::CurrentThread.GetApartmentState() -ne 'STA') { return $false }
    try {
        Add-Type -AssemblyName PresentationFramework, PresentationCore, WindowsBase -ErrorAction Stop
        return $true
    } catch { return $false }
}

$script:WindowXaml = @'
<Window xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation"
        xmlns:x="http://schemas.microsoft.com/winfx/2006/xaml"
        xmlns:shell="clr-namespace:System.Windows.Shell;assembly=PresentationFramework"
        Title="MrBeast Discord Scam Remover" Width="940" Height="640" MinWidth="780" MinHeight="520"
        WindowStartupLocation="CenterScreen" UseLayoutRounding="True" SnapsToDevicePixels="True"
        TextOptions.TextFormattingMode="Ideal" FontFamily="Segoe UI" FontSize="15">
  <shell:WindowChrome.WindowChrome>
    <shell:WindowChrome CaptionHeight="56" ResizeBorderThickness="6" GlassFrameThickness="0,0,0,1" UseAeroCaptionButtons="False"/>
  </shell:WindowChrome.WindowChrome>
  <Window.TaskbarItemInfo><TaskbarItemInfo x:Name="Taskbar"/></Window.TaskbarItemInfo>
  <Window.Resources>
    <SolidColorBrush x:Key="Fore" Color="#16130B"/>
    <SolidColorBrush x:Key="Label" Color="#FFD400"/>
    <SolidColorBrush x:Key="Ink" Color="#16130B"/>
    <SolidColorBrush x:Key="Yellow" Color="#FFD400"/>
    <SolidColorBrush x:Key="Paper" Color="#FFFDF5"/>
    <SolidColorBrush x:Key="Muted" Color="#5C5746"/>
    <SolidColorBrush x:Key="Red" Color="#D3221B"/>
    <SolidColorBrush x:Key="Green" Color="#23C063"/>
    <FontFamily x:Key="Sign">Bahnschrift, Segoe UI</FontFamily>
    <FontFamily x:Key="Icon">Segoe MDL2 Assets</FontFamily>
    <DrawingImage x:Key="LogoDark">
      <DrawingImage.Drawing>
        <DrawingGroup>
          <GeometryDrawing Brush="#16130B"><GeometryDrawing.Geometry><RectangleGeometry Rect="16,16,68,68" RadiusX="11" RadiusY="11"><RectangleGeometry.Transform><RotateTransform Angle="45" CenterX="50" CenterY="50"/></RectangleGeometry.Transform></RectangleGeometry></GeometryDrawing.Geometry></GeometryDrawing>
          <GeometryDrawing><GeometryDrawing.Pen><Pen Brush="#FFD400" Thickness="2.2"/></GeometryDrawing.Pen><GeometryDrawing.Geometry><RectangleGeometry Rect="20.5,20.5,59,59" RadiusX="7.5" RadiusY="7.5"><RectangleGeometry.Transform><RotateTransform Angle="45" CenterX="50" CenterY="50"/></RectangleGeometry.Transform></RectangleGeometry></GeometryDrawing.Geometry></GeometryDrawing>
          <DrawingGroup><DrawingGroup.Transform><ScaleTransform ScaleX="0.86" ScaleY="0.86" CenterX="50" CenterY="51"/></DrawingGroup.Transform>
            <GeometryDrawing><GeometryDrawing.Pen><Pen Brush="#FFD400" Thickness="4.6" LineJoin="Round" StartLineCap="Round" EndLineCap="Round"/></GeometryDrawing.Pen><GeometryDrawing.Geometry>M50,37 C44,24 33,22 33,29.5 C33,35 41,37 50,37 C59,37 67,35 67,29.5 C67,22 56,24 50,37</GeometryDrawing.Geometry></GeometryDrawing>
          <GeometryDrawing Brush="#FFD400" Geometry="F0 M29,37 H71 A2.5,2.5 0 0 1 73.5,39.5 V46 A2.5,2.5 0 0 1 71,48.5 H56.2 L56.8,37 H43.2 L43.8,48.5 H29 A2.5,2.5 0 0 1 26.5,46 V39.5 A2.5,2.5 0 0 1 29,37 Z M30,51.5 H44 L44.6,62 A5.4,4.4 0 0 0 55.4,62 L56,51.5 H70 V73.5 A3,3 0 0 1 67,76.5 H33 A3,3 0 0 1 30,73.5 Z M50,68 A3.9,3.9 0 0 0 50,75.8 A3.9,3.9 0 0 0 50,68 Z"/>
          </DrawingGroup>
        </DrawingGroup>
      </DrawingImage.Drawing>
    </DrawingImage>
    <DrawingImage x:Key="LogoSmall">
      <DrawingImage.Drawing>
        <DrawingGroup>
          <GeometryDrawing Brush="#16130B"><GeometryDrawing.Geometry><RectangleGeometry Rect="16,16,68,68" RadiusX="11" RadiusY="11"><RectangleGeometry.Transform><RotateTransform Angle="45" CenterX="50" CenterY="50"/></RectangleGeometry.Transform></RectangleGeometry></GeometryDrawing.Geometry></GeometryDrawing>
          <DrawingGroup><DrawingGroup.Transform><ScaleTransform ScaleX="1.06" ScaleY="1.06" CenterX="50" CenterY="51"/></DrawingGroup.Transform>
            <GeometryDrawing><GeometryDrawing.Pen><Pen Brush="#FFD400" Thickness="5.4" LineJoin="Round" StartLineCap="Round" EndLineCap="Round"/></GeometryDrawing.Pen><GeometryDrawing.Geometry>M50,37 C44,24 33,22 33,29.5 C33,35 41,37 50,37 C59,37 67,35 67,29.5 C67,22 56,24 50,37</GeometryDrawing.Geometry></GeometryDrawing>
          <GeometryDrawing Brush="#FFD400" Geometry="F0 M29,37 H71 A2.5,2.5 0 0 1 73.5,39.5 V46 A2.5,2.5 0 0 1 71,48.5 H56.2 L56.8,37 H43.2 L43.8,48.5 H29 A2.5,2.5 0 0 1 26.5,46 V39.5 A2.5,2.5 0 0 1 29,37 Z M30,51.5 H44 L44.6,62 A5.4,4.4 0 0 0 55.4,62 L56,51.5 H70 V73.5 A3,3 0 0 1 67,76.5 H33 A3,3 0 0 1 30,73.5 Z M50,68 A3.9,3.9 0 0 0 50,75.8 A3.9,3.9 0 0 0 50,68 Z"/>
          </DrawingGroup>
        </DrawingGroup>
      </DrawingImage.Drawing>
    </DrawingImage>
    <DrawingImage x:Key="LogoBadge">
      <DrawingImage.Drawing>
        <DrawingGroup>
          <GeometryDrawing Brush="#FFD400"><GeometryDrawing.Geometry><RectangleGeometry Rect="16,16,68,68" RadiusX="11" RadiusY="11"><RectangleGeometry.Transform><RotateTransform Angle="45" CenterX="50" CenterY="50"/></RectangleGeometry.Transform></RectangleGeometry></GeometryDrawing.Geometry></GeometryDrawing>
          <DrawingGroup><DrawingGroup.Transform><ScaleTransform ScaleX="1.06" ScaleY="1.06" CenterX="50" CenterY="51"/></DrawingGroup.Transform>
            <GeometryDrawing><GeometryDrawing.Pen><Pen Brush="#16130B" Thickness="5.4" LineJoin="Round" StartLineCap="Round" EndLineCap="Round"/></GeometryDrawing.Pen><GeometryDrawing.Geometry>M50,37 C44,24 33,22 33,29.5 C33,35 41,37 50,37 C59,37 67,35 67,29.5 C67,22 56,24 50,37</GeometryDrawing.Geometry></GeometryDrawing>
          <GeometryDrawing Brush="#16130B" Geometry="F0 M29,37 H71 A2.5,2.5 0 0 1 73.5,39.5 V46 A2.5,2.5 0 0 1 71,48.5 H56.2 L56.8,37 H43.2 L43.8,48.5 H29 A2.5,2.5 0 0 1 26.5,46 V39.5 A2.5,2.5 0 0 1 29,37 Z M30,51.5 H44 L44.6,62 A5.4,4.4 0 0 0 55.4,62 L56,51.5 H70 V73.5 A3,3 0 0 1 67,76.5 H33 A3,3 0 0 1 30,73.5 Z M50,68 A3.9,3.9 0 0 0 50,75.8 A3.9,3.9 0 0 0 50,68 Z"/>
          </DrawingGroup>
        </DrawingGroup>
      </DrawingImage.Drawing>
    </DrawingImage>
    <DrawingImage x:Key="LogoCheck">
      <DrawingImage.Drawing>
        <DrawingGroup>
          <GeometryDrawing Brush="#16130B"><GeometryDrawing.Geometry><RectangleGeometry Rect="16,16,68,68" RadiusX="11" RadiusY="11"><RectangleGeometry.Transform><RotateTransform Angle="45" CenterX="50" CenterY="50"/></RectangleGeometry.Transform></RectangleGeometry></GeometryDrawing.Geometry></GeometryDrawing>
          <GeometryDrawing><GeometryDrawing.Pen><Pen Brush="#23C063" Thickness="2.2"/></GeometryDrawing.Pen><GeometryDrawing.Geometry><RectangleGeometry Rect="20.5,20.5,59,59" RadiusX="7.5" RadiusY="7.5"><RectangleGeometry.Transform><RotateTransform Angle="45" CenterX="50" CenterY="50"/></RectangleGeometry.Transform></RectangleGeometry></GeometryDrawing.Geometry></GeometryDrawing>
          <GeometryDrawing Geometry="M32,51 L45,64 L69,38"><GeometryDrawing.Pen><Pen Brush="#23C063" Thickness="9" LineJoin="Round" StartLineCap="Round" EndLineCap="Round"/></GeometryDrawing.Pen></GeometryDrawing>
        </DrawingGroup>
      </DrawingImage.Drawing>
    </DrawingImage>
    <Style x:Key="Focus"><Setter Property="Control.Template"><Setter.Value><ControlTemplate><Rectangle Margin="-5" RadiusX="16" RadiusY="16" Stroke="{DynamicResource Fore}" StrokeThickness="2" StrokeDashArray="2 2"/></ControlTemplate></Setter.Value></Setter></Style>
    <Style x:Key="Big" TargetType="Button">
      <Setter Property="Foreground" Value="{DynamicResource Label}"/>
      <Setter Property="Background" Value="{DynamicResource Ink}"/>
      <Setter Property="FontFamily" Value="{StaticResource Sign}"/>
      <Setter Property="FontWeight" Value="Bold"/>
      <Setter Property="FontSize" Value="24"/>
      <Setter Property="Padding" Value="30,15"/>
      <Setter Property="Cursor" Value="Hand"/>
      <Setter Property="HorizontalAlignment" Value="Left"/>
      <Setter Property="FocusVisualStyle" Value="{StaticResource Focus}"/>
      <Setter Property="Template"><Setter.Value>
        <ControlTemplate TargetType="Button">
          <Border x:Name="Plate" Background="{TemplateBinding Background}" CornerRadius="12" Padding="{TemplateBinding Padding}" RenderTransformOrigin="0.5,0.5">
            <Border.RenderTransform><ScaleTransform x:Name="Scale"/></Border.RenderTransform>
            <ContentPresenter HorizontalAlignment="Center" VerticalAlignment="Center"/>
          </Border>
          <ControlTemplate.Triggers>
            <Trigger Property="IsMouseOver" Value="True">
              <Trigger.EnterActions><BeginStoryboard><Storyboard><DoubleAnimation Storyboard.TargetName="Scale" Storyboard.TargetProperty="ScaleX" To="1.03" Duration="0:0:0.12"/><DoubleAnimation Storyboard.TargetName="Scale" Storyboard.TargetProperty="ScaleY" To="1.03" Duration="0:0:0.12"/></Storyboard></BeginStoryboard></Trigger.EnterActions>
              <Trigger.ExitActions><BeginStoryboard><Storyboard><DoubleAnimation Storyboard.TargetName="Scale" Storyboard.TargetProperty="ScaleX" To="1" Duration="0:0:0.12"/><DoubleAnimation Storyboard.TargetName="Scale" Storyboard.TargetProperty="ScaleY" To="1" Duration="0:0:0.12"/></Storyboard></BeginStoryboard></Trigger.ExitActions>
            </Trigger>
            <Trigger Property="IsPressed" Value="True"><Setter TargetName="Plate" Property="Opacity" Value="0.85"/></Trigger>
            <Trigger Property="IsEnabled" Value="False"><Setter TargetName="Plate" Property="Opacity" Value="0.35"/></Trigger>
          </ControlTemplate.Triggers>
        </ControlTemplate>
      </Setter.Value></Setter>
    </Style>
    <Style x:Key="Line" TargetType="Button">
      <Setter Property="Foreground" Value="{DynamicResource Fore}"/>
      <Setter Property="FontFamily" Value="{StaticResource Sign}"/>
      <Setter Property="FontWeight" Value="SemiBold"/>
      <Setter Property="FontSize" Value="16"/>
      <Setter Property="Padding" Value="18,10"/>
      <Setter Property="Cursor" Value="Hand"/>
      <Setter Property="HorizontalAlignment" Value="Left"/>
      <Setter Property="FocusVisualStyle" Value="{StaticResource Focus}"/>
      <Setter Property="Template"><Setter.Value>
        <ControlTemplate TargetType="Button">
          <Grid>
            <Border x:Name="Wash" Background="{TemplateBinding Foreground}" CornerRadius="10" Opacity="0"/>
            <Border BorderBrush="{TemplateBinding Foreground}" BorderThickness="2" CornerRadius="10" Padding="{TemplateBinding Padding}">
              <ContentPresenter HorizontalAlignment="Center" VerticalAlignment="Center"/>
            </Border>
          </Grid>
          <ControlTemplate.Triggers>
            <Trigger Property="IsMouseOver" Value="True"><Setter TargetName="Wash" Property="Opacity" Value="0.12"/></Trigger>
            <Trigger Property="IsPressed" Value="True"><Setter TargetName="Wash" Property="Opacity" Value="0.22"/></Trigger>
            <Trigger Property="IsEnabled" Value="False"><Setter Property="Opacity" Value="0.4"/></Trigger>
          </ControlTemplate.Triggers>
        </ControlTemplate>
      </Setter.Value></Setter>
    </Style>
    <Style x:Key="Plain" TargetType="Button">
      <Setter Property="Foreground" Value="{DynamicResource Fore}"/>
      <Setter Property="FontSize" Value="14"/>
      <Setter Property="Cursor" Value="Hand"/>
      <Setter Property="FocusVisualStyle" Value="{StaticResource Focus}"/>
      <Setter Property="Template"><Setter.Value>
        <ControlTemplate TargetType="Button">
          <Border x:Name="Wash" Background="Transparent" CornerRadius="8" Padding="8,5"><TextBlock x:Name="Text" Text="{TemplateBinding Content}" TextDecorations="Underline"/></Border>
          <ControlTemplate.Triggers><Trigger Property="IsMouseOver" Value="True"><Setter TargetName="Text" Property="TextDecorations" Value="{x:Null}"/></Trigger></ControlTemplate.Triggers>
        </ControlTemplate>
      </Setter.Value></Setter>
    </Style>
    <Style x:Key="Caption" TargetType="Button">
      <Setter Property="Foreground" Value="{DynamicResource Fore}"/>
      <Setter Property="FontFamily" Value="{StaticResource Icon}"/>
      <Setter Property="FontSize" Value="11"/>
      <Setter Property="Width" Value="40"/><Setter Property="Height" Value="32"/>
      <Setter Property="shell:WindowChrome.IsHitTestVisibleInChrome" Value="True"/>
      <Setter Property="Template"><Setter.Value>
        <ControlTemplate TargetType="Button">
          <Grid Background="Transparent"><Border x:Name="Wash" Background="{TemplateBinding Foreground}" CornerRadius="8" Opacity="0"/><ContentPresenter HorizontalAlignment="Center" VerticalAlignment="Center"/></Grid>
          <ControlTemplate.Triggers><Trigger Property="IsMouseOver" Value="True"><Setter TargetName="Wash" Property="Opacity" Value="0.16"/></Trigger></ControlTemplate.Triggers>
        </ControlTemplate>
      </Setter.Value></Setter>
    </Style>
    <Style x:Key="H1" TargetType="TextBlock">
      <Setter Property="FontFamily" Value="{StaticResource Sign}"/><Setter Property="FontWeight" Value="Bold"/><Setter Property="FontStretch" Value="Condensed"/>
      <Setter Property="FontSize" Value="66"/><Setter Property="LineHeight" Value="63"/><Setter Property="LineStackingStrategy" Value="BlockLineHeight"/>
      <Setter Property="TextWrapping" Value="Wrap"/>
    </Style>
    <Style x:Key="Lead" TargetType="TextBlock">
      <Setter Property="FontSize" Value="17"/><Setter Property="LineHeight" Value="25"/><Setter Property="TextWrapping" Value="Wrap"/>
    </Style>
    <Style TargetType="ScrollBar">
      <Setter Property="Width" Value="10"/>
      <Setter Property="Template"><Setter.Value>
        <ControlTemplate TargetType="ScrollBar">
          <Track x:Name="PART_Track" IsDirectionReversed="True">
            <Track.Thumb><Thumb><Thumb.Template><ControlTemplate TargetType="Thumb"><Border CornerRadius="4" Margin="2,0" Background="{DynamicResource Fore}" Opacity="0.55"/></ControlTemplate></Thumb.Template></Thumb></Track.Thumb>
          </Track>
        </ControlTemplate>
      </Setter.Value></Setter>
    </Style>
  </Window.Resources>

  <Grid x:Name="Root">
    <Grid.Background><SolidColorBrush x:Name="Plate" Color="#FFD400"/></Grid.Background>
    <Border BorderBrush="{DynamicResource Fore}" BorderThickness="3" CornerRadius="16" Margin="10"/>

    <DockPanel Margin="13">
      <Grid DockPanel.Dock="Top" Height="46" Margin="16,4,8,0">
        <StackPanel Orientation="Horizontal" VerticalAlignment="Center">
          <Image Source="{StaticResource LogoSmall}" Width="34" Height="34"/>
          <TextBlock Text="MrBeast Discord Scam Remover" FontFamily="{StaticResource Sign}" FontWeight="Bold" FontSize="16" Margin="10,0,0,0" VerticalAlignment="Center" Foreground="{DynamicResource Fore}"/>
          <TextBlock x:Name="Version" FontFamily="{StaticResource Sign}" FontSize="14" Margin="8,1,0,0" VerticalAlignment="Center" Foreground="{DynamicResource Fore}" Opacity="0.7"/>
        </StackPanel>
        <StackPanel Orientation="Horizontal" HorizontalAlignment="Right" VerticalAlignment="Center">
          <Button x:Name="Minimize" Style="{StaticResource Caption}" Content="&#xE921;" AutomationProperties.Name="Minimize"/>
          <Button x:Name="CloseWindow" Style="{StaticResource Caption}" Content="&#xE8BB;" AutomationProperties.Name="Close window"/>
        </StackPanel>
      </Grid>

      <Grid Margin="34,8,34,28" TextElement.Foreground="{DynamicResource Fore}">


        <Grid x:Name="HomeView">
          <Grid.ColumnDefinitions><ColumnDefinition Width="1.35*"/><ColumnDefinition Width="*"/></Grid.ColumnDefinitions>
          <Grid.RowDefinitions><RowDefinition/><RowDefinition Height="Auto"/></Grid.RowDefinitions>
          <Viewbox StretchDirection="DownOnly" HorizontalAlignment="Left" VerticalAlignment="Center">
          <StackPanel Width="490">
            <TextBlock Style="{StaticResource H1}" Text="Is the MrBeast scam on this PC?"/>
            <TextBlock Style="{StaticResource Lead}" Margin="0,18,20,0" Text="This finds the malware behind the fake giveaway, removes it and repairs what it changed."/>
            <StackPanel Orientation="Horizontal" Margin="0,28,0,0">
              <Button x:Name="Scan" Style="{StaticResource Big}" Content="Check this PC" IsDefault="True"/>
              <TextBlock Margin="20,0,0,0" VerticalAlignment="Center" FontSize="14" LineHeight="19"><Run Text="Takes 2 to 5 minutes."/><LineBreak/><Run Text="Checking changes nothing."/></TextBlock>
            </StackPanel>
          </StackPanel>
          </Viewbox>
          <Image Grid.Column="1" Source="{StaticResource LogoDark}" MaxWidth="330" MaxHeight="330" Margin="10,0,0,0" HorizontalAlignment="Right"/>
          <StackPanel Grid.Row="1" Grid.ColumnSpan="2">
            <Border x:Name="BackupBar" Visibility="Collapsed" BorderBrush="{DynamicResource Fore}" BorderThickness="2" CornerRadius="12" Padding="18,10,10,10" Margin="0,14,0,0">
              <DockPanel>
                <Button x:Name="Restore" DockPanel.Dock="Right" Style="{StaticResource Line}" Content="Put everything back"/>
                <TextBlock x:Name="BackupText" VerticalAlignment="Center" TextWrapping="Wrap"/>
              </DockPanel>
            </Border>
            <Border x:Name="AccountBar" Visibility="Collapsed" BorderBrush="{DynamicResource Fore}" BorderThickness="2" CornerRadius="12" Padding="18,10,10,10" Margin="0,10,0,0">
              <TextBlock x:Name="AccountText" TextWrapping="Wrap"/>
            </Border>
            <Border x:Name="AdminBar" Visibility="Collapsed" BorderBrush="{DynamicResource Fore}" BorderThickness="2" CornerRadius="12" Padding="18,10,10,10" Margin="0,10,0,0">
              <DockPanel>
                <Button x:Name="Elevate" DockPanel.Dock="Right" Style="{StaticResource Line}" Content="Restart as administrator"/>
                <TextBlock VerticalAlignment="Center" TextWrapping="Wrap" Text="Without administrator rights some checks are skipped."/>
              </DockPanel>
            </Border>
          </StackPanel>
        </Grid>

        <!-- scan, removal, restore -->
        <Grid x:Name="WorkView" Visibility="Collapsed">
          <Grid.RowDefinitions><RowDefinition Height="Auto"/><RowDefinition Height="Auto"/><RowDefinition/></Grid.RowDefinitions>
          <DockPanel Margin="0,12,0,0">
            <TextBlock x:Name="WorkClock" DockPanel.Dock="Right" FontFamily="{StaticResource Sign}" FontWeight="Bold" FontSize="28" VerticalAlignment="Bottom" Margin="0,0,0,6"/>
            <TextBlock x:Name="WorkTitle" Style="{StaticResource H1}" Text="Checking this PC"/>
          </DockPanel>
          <StackPanel Grid.Row="1" Margin="0,16,0,0">
            <Border x:Name="Track" Height="46" BorderBrush="{DynamicResource Fore}" BorderThickness="3" CornerRadius="12" SnapsToDevicePixels="False">
              <Grid x:Name="TrackInner" Margin="3" HorizontalAlignment="Stretch">
                <Border x:Name="Fill" HorizontalAlignment="Left" Width="0" CornerRadius="7">
                  <Border.Background>
                    <DrawingBrush TileMode="Tile" Viewport="0,0,48,48" ViewportUnits="Absolute" Viewbox="0,0,48,48" ViewboxUnits="Absolute">
                      <DrawingBrush.Transform><TranslateTransform x:Name="TapeMove"/></DrawingBrush.Transform>
                      <DrawingBrush.Drawing>
                        <DrawingGroup>
                          <GeometryDrawing Brush="#FFD400" Geometry="M0,0 H48 V48 H0 Z"/>
                          <GeometryDrawing Brush="#16130B" Geometry="M0,0 H24 L0,24 Z M48,0 V24 L24,48 H0 Z"/>
                        </DrawingGroup>
                      </DrawingBrush.Drawing>
                    </DrawingBrush>
                  </Border.Background>
                </Border>
              </Grid>
            </Border>
            <TextBlock x:Name="WorkNow" Margin="2,12,0,0" FontSize="16" TextTrimming="CharacterEllipsis"/>
          </StackPanel>
          <UniformGrid x:Name="Areas" Grid.Row="2" Columns="4" Rows="2" Margin="-6,20,-6,-6"/>
          <ScrollViewer x:Name="WorkLog" Grid.Row="2" Margin="0,20,0,0" VerticalScrollBarVisibility="Auto" Visibility="Collapsed"><StackPanel x:Name="WorkLines"/></ScrollViewer>
        </Grid>

        <!-- result -->
        <Grid x:Name="ResultView" Visibility="Collapsed">
          <Grid.ColumnDefinitions><ColumnDefinition Width="*"/><ColumnDefinition Width="1.25*"/></Grid.ColumnDefinitions>
          <StackPanel VerticalAlignment="Center" Margin="0,0,34,0">
            <TextBlock x:Name="ResultTitle" Style="{StaticResource H1}"/>
            <TextBlock x:Name="ResultText" Style="{StaticResource Lead}" Margin="0,16,0,0"/>
            <Button x:Name="ResultMain" Style="{StaticResource Big}" Margin="0,26,0,0"/>
            <Button x:Name="ResultSecond" Style="{StaticResource Line}" Margin="0,12,0,0"/>
            <WrapPanel Margin="-8,18,0,0">
              <Button x:Name="SaveAccount" Style="{StaticResource Plain}" Content="My account still sends the scam"/>
              <Button x:Name="OpenBackup" Style="{StaticResource Plain}" Content="Backup folder"/>
              <Button x:Name="OpenReport" Style="{StaticResource Plain}" Content="Report"/>
              <Button x:Name="DeleteBackup" Style="{StaticResource Plain}" Content="Delete backup"/>
            </WrapPanel>
          </StackPanel>
          <Image x:Name="ResultArt" Source="{StaticResource LogoCheck}" Grid.Column="1" MaxWidth="340" MaxHeight="340" HorizontalAlignment="Center"/>
          <ScrollViewer x:Name="ResultScroll" Grid.Column="1" VerticalScrollBarVisibility="Auto" Margin="0,4,-14,0"><StackPanel x:Name="Cards" Margin="0,0,14,0"/></ScrollViewer>
        </Grid>
      </Grid>
    </DockPanel>

    <Grid x:Name="Sheet" Visibility="Collapsed">
      <Border Background="#16130B" Opacity="0.72"/>
      <Border Background="{StaticResource Paper}" CornerRadius="18" MaxWidth="520" HorizontalAlignment="Center" VerticalAlignment="Center" Padding="32,28" TextElement.Foreground="{StaticResource Ink}">
        <StackPanel>
          <TextBlock x:Name="SheetTitle" FontFamily="{StaticResource Sign}" FontWeight="Bold" FontSize="28" TextWrapping="Wrap"/>
          <TextBlock x:Name="SheetText" Style="{StaticResource Lead}" FontSize="16" Margin="0,10,0,0"/>
          <StackPanel Orientation="Horizontal" Margin="0,24,0,0">
            <Button x:Name="SheetYes" Style="{StaticResource Big}" FontSize="19" Padding="24,11"/>
            <Button x:Name="SheetNo" Style="{StaticResource Line}" Foreground="{StaticResource Ink}" Margin="12,0,0,0"/>
          </StackPanel>
        </StackPanel>
      </Border>
    </Grid>
  </Grid>
</Window>
'@

$script:CardXaml = @'
<Border xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation" xmlns:x="http://schemas.microsoft.com/winfx/2006/xaml"
        Background="#FFFDF5" CornerRadius="12" Padding="16,13,8,13" Margin="0,0,0,8" TextElement.Foreground="#16130B">
  <Grid>
    <Grid.ColumnDefinitions><ColumnDefinition Width="Auto"/><ColumnDefinition/><ColumnDefinition Width="Auto"/></Grid.ColumnDefinitions>
    <CheckBox x:Name="Pick" VerticalAlignment="Top" Margin="0,1,14,0" Cursor="Hand">
      <CheckBox.Template>
        <ControlTemplate TargetType="CheckBox">
          <Border x:Name="Box" Width="24" Height="24" CornerRadius="6" BorderThickness="2" BorderBrush="#16130B" Background="Transparent">
            <Path x:Name="Tick" Data="M4,10 L8.5,14.5 L16.5,5.5" Stroke="#FFFDF5" StrokeThickness="3" StrokeStartLineCap="Round" StrokeEndLineCap="Round" StrokeLineJoin="Round" Visibility="Hidden"/>
          </Border>
          <ControlTemplate.Triggers>
            <Trigger Property="IsChecked" Value="True"><Setter TargetName="Tick" Property="Visibility" Value="Visible"/><Setter TargetName="Box" Property="Background" Value="#16130B"/></Trigger>
          </ControlTemplate.Triggers>
        </ControlTemplate>
      </CheckBox.Template>
    </CheckBox>
    <Border x:Name="Badge" Width="28" Height="28" CornerRadius="14" Background="#16130B" VerticalAlignment="Top" Margin="0,0,14,0" Visibility="Collapsed">
      <TextBlock x:Name="BadgeText" Foreground="#FFFDF5" FontSize="13" HorizontalAlignment="Center" VerticalAlignment="Center"/>
    </Border>
    <StackPanel Grid.Column="1">
      <TextBlock x:Name="CardTitle" FontWeight="SemiBold" FontSize="15.5" TextWrapping="Wrap"/>
      <TextBlock x:Name="CardPlace" FontSize="13" Foreground="#5C5746" Margin="0,2,0,0" TextTrimming="CharacterEllipsis"/>
      <TextBlock x:Name="CardMore" FontSize="13" LineHeight="19" Foreground="#5C5746" Margin="0,8,8,0" TextWrapping="Wrap" Visibility="Collapsed"/>
    </StackPanel>
    <Button x:Name="Toggle" Grid.Column="2" Style="{DynamicResource Caption}" Foreground="#16130B" Content="&#xE70D;" VerticalAlignment="Top" AutomationProperties.Name="Details"/>
  </Grid>
</Border>
'@

$script:AreaXaml = @'
<Border xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation" xmlns:x="http://schemas.microsoft.com/winfx/2006/xaml"
        x:Name="Tile" Margin="6" CornerRadius="12" BorderThickness="2.5" BorderBrush="#16130B" Padding="16,13" Opacity="0.45">
  <Grid>
    <TextBlock x:Name="AreaIcon" FontFamily="Segoe MDL2 Assets" FontSize="26" Foreground="#16130B" HorizontalAlignment="Left" VerticalAlignment="Top"/>
    <TextBlock x:Name="AreaMark" FontFamily="Segoe MDL2 Assets" FontSize="20" Foreground="#16130B" HorizontalAlignment="Right" VerticalAlignment="Top"/>
    <StackPanel VerticalAlignment="Bottom">
      <TextBlock x:Name="AreaName" FontFamily="Bahnschrift, Segoe UI" FontWeight="Bold" FontSize="19" Foreground="#16130B"/>
      <TextBlock x:Name="AreaState" FontSize="13" Foreground="#16130B"/>
    </StackPanel>
  </Grid>
</Border>
'@

# Name, icon in Segoe MDL2 Assets.
$script:AreaList = @(
    @('Discord', 0xE8BD), @('Wallets', 0xE8C7), @('Browsers', 0xE774), @('Programs', 0xE756),
    @('Autostart', 0xE7E8), @('Windows', 0xE713), @('Traces', 0xE81C), @('Files', 0xE8B7)
)

function Get-CountText {
    param([int]$Count, [string]$One, [string]$Many)
    if ($Count -eq 1) { return ('1 ' + $One) }
    return ('{0} {1}' -f $Count, $Many)
}

function New-AppWindow {
    $window = [Windows.Markup.XamlReader]::Parse($script:WindowXaml)
    $parts = @{}
    foreach ($match in [regex]::Matches($script:WindowXaml, 'x:Name="(\w+)"')) {
        $name = $match.Groups[1].Value
        $parts[$name] = $window.FindName($name)
    }

    $script:App = @{
        Window = $window; Part = $parts; Job = $null; JobName = ''; Runspace = $null; Started = $null
        Progress = 0.0; Step = 0; Area = ''; Areas = @{}; AreaFound = @{}; Cards = @(); OnMain = $null; OnSecond = $null
        OnYes = $null; OnNo = $null; BackupPath = ''; Reported = $false; Closing = $false
    }

    $parts.Version.Text = $script:Version
    $image = [Windows.Media.Imaging.RenderTargetBitmap]::new(64, 64, 96, 96, [Windows.Media.PixelFormats]::Pbgra32)
    $visual = [Windows.Media.DrawingVisual]::new()
    $context = $visual.RenderOpen()
    $context.DrawImage($window.Resources['LogoBadge'], ([Windows.Rect]::new(0, 0, 64, 64)))
    $context.Close()
    $image.Render($visual)
    $window.Icon = $image

    # A laptop at 125 or 150 percent has less room than the design.
    $area = [Windows.SystemParameters]::WorkArea
    if ($window.Height -gt $area.Height - 16) { $window.Height = [Math]::Max($window.MinHeight, $area.Height - 16) }
    if ($window.Width -gt $area.Width - 16) { $window.Width = [Math]::Max($window.MinWidth, $area.Width - 16) }

    foreach ($entry in $script:AreaList) {
        $tile = [Windows.Markup.XamlReader]::Parse($script:AreaXaml)
        $tile.FindName('AreaIcon').Text = [string][char]$entry[1]
        $tile.FindName('AreaName').Text = $entry[0]
        $script:App.Areas[$entry[0]] = $tile
        [void]$parts.Areas.Children.Add($tile)
    }
    return $window
}

function Set-AppColor {
    param([string]$State)

    # Yellow: not sure yet. Red: infected. Green: clean.
    $back = '#FFD400'; $fore = '#16130B'; $label = '#FFD400'
    if ($State -eq 'Red')   { $back = '#D3221B'; $fore = '#FFFFFF'; $label = '#FFFFFF' }
    if ($State -eq 'Green') { $back = '#23C063'; $label = '#23C063' }

    $convert = { param($text) [Windows.Media.ColorConverter]::ConvertFromString($text) }
    $script:App.Window.Resources['Fore'] = [Windows.Media.SolidColorBrush]::new((& $convert $fore))
    $script:App.Window.Resources['Label'] = [Windows.Media.SolidColorBrush]::new((& $convert $label))
    $time = [Windows.Duration]::new([TimeSpan]::FromMilliseconds(350))
    $change = [Windows.Media.Animation.ColorAnimation]::new((& $convert $back), $time)
    $script:App.Part.Plate.BeginAnimation([Windows.Media.SolidColorBrush]::ColorProperty, $change)

    $bar = $script:App.Part.Taskbar
    $bar.ProgressState = 'None'
    if ($State -eq 'Red') { $bar.ProgressState = 'Error'; $bar.ProgressValue = 1 }
}

function Show-AppView {
    param([string]$Name)

    foreach ($view in @('HomeView', 'WorkView', 'ResultView')) {
        $part = $script:App.Part[$view]
        if ($view -ne $Name) { $part.Visibility = 'Collapsed'; continue }
        $part.Visibility = 'Visible'
        $time = [Windows.Duration]::new([TimeSpan]::FromMilliseconds(260))
        $part.BeginAnimation([Windows.UIElement]::OpacityProperty, ([Windows.Media.Animation.DoubleAnimation]::new(0, 1, $time)))
    }
}

function Set-AppProgress {
    param([double]$Value)

    $Value = [Math]::Max(0.0, [Math]::Min(1.0, $Value))
    $script:App.Progress = $Value
    $width = $script:App.Part.TrackInner.ActualWidth * $Value
    $time = [Windows.Duration]::new([TimeSpan]::FromMilliseconds(400))
    $script:App.Part.Fill.BeginAnimation([Windows.FrameworkElement]::WidthProperty, ([Windows.Media.Animation.DoubleAnimation]::new($width, $time)))
    $script:App.Part.Taskbar.ProgressState = 'Normal'
    $script:App.Part.Taskbar.ProgressValue = $Value
}

function Set-AreaTile {
    param([string]$Name, [string]$State)

    $tile = $script:App.Areas[$Name]
    if (-not $tile) { return }
    $found = [int]$script:App.AreaFound[$Name]
    $back = 'Transparent'; $fore = '#16130B'; $mark = ''; $text = ''
    switch ($State) {
        'Now'   { $back = '#16130B'; $fore = '#FFD400'; $text = 'checking' }
        'Clean' { $mark = [string][char]0xE73E; $text = 'nothing found' }
        'Found' { $back = '#D3221B'; $fore = '#FFFFFF'; $mark = [string][char]0xE7BA; $text = (Get-CountText $found 'thing found' 'things found') }
        'Note'  { $mark = [string][char]0xE946; $text = (Get-CountText $found 'thing to look at' 'things to look at') }
    }
    $tile.Opacity = 1
    if ($State -eq 'Wait') { $tile.Opacity = 0.45 }
    $brush = [Windows.Media.BrushConverter]::new()
    $tile.Background = $brush.ConvertFromString($back)
    foreach ($part in @('AreaIcon', 'AreaMark', 'AreaName', 'AreaState')) { $tile.FindName($part).Foreground = $brush.ConvertFromString($fore) }
    $tile.FindName('AreaMark').Text = $mark
    $tile.FindName('AreaState').Text = $text
}

function Add-AppHeading {
    param([string]$Text, [string]$Note = '')

    $block = [Windows.Controls.TextBlock]::new()
    $block.FontFamily = $script:App.Window.Resources['Sign']
    $block.FontWeight = 'Bold'
    $block.FontSize = 20
    $block.TextWrapping = 'Wrap'
    $top = 14
    if ($script:App.Part.Cards.Children.Count -eq 0) { $top = 0 }
    $block.Margin = [Windows.Thickness]::new(2, $top, 0, 8)
    $block.Text = $Text
    if ($Note) {
        $run = [Windows.Documents.Run]::new("`n" + $Note)
        $run.FontFamily = [Windows.Media.FontFamily]::new('Segoe UI')
        $run.FontWeight = 'Normal'
        $run.FontSize = 14
        [void]$block.Inlines.Add($run)
    }
    [void]$script:App.Part.Cards.Children.Add($block)
}

function Add-AppCard {
    param([string]$Title, [string]$Place = '', [string]$More = '', [string]$Badge = '', [switch]$Icon, $Finding = $null, [switch]$Picked, [switch]$Open)

    # Text goes in as properties, never as markup: file names come from malware.
    $card = [Windows.Markup.XamlReader]::Parse($script:CardXaml)
    $card.FindName('CardTitle').Text = $Title
    $spot = $card.FindName('CardPlace')
    $spot.Text = $Place
    $spot.ToolTip = $Place
    if (-not $Place) { $spot.Visibility = 'Collapsed' }

    $detail = $card.FindName('CardMore')
    $detail.Text = $More
    $toggle = $card.FindName('Toggle')
    $toggle.Tag = $detail
    if (-not $More) { $toggle.Visibility = 'Hidden' }
    if ($Open -and $More) { $detail.Visibility = 'Visible'; $toggle.Visibility = 'Hidden' }
    $toggle.add_Click({
        param($source)
        if ($source.Tag.Visibility -eq 'Visible') {
            $source.Tag.Visibility = 'Collapsed'; $source.Content = [string][char]0xE70D
        } else {
            $source.Tag.Visibility = 'Visible'; $source.Content = [string][char]0xE70E
        }
    })

    $pick = $card.FindName('Pick')
    if ($Finding) {
        $pick.IsChecked = [bool]$Picked
        $pick.Tag = $Finding
        [Windows.Automation.AutomationProperties]::SetName($pick, $Title)
        $pick.add_Click({ Update-AppSelection })
        $script:App.Cards += $pick
    } else {
        $pick.Visibility = 'Collapsed'
        if ($Badge) {
            $card.FindName('Badge').Visibility = 'Visible'
            $text = $card.FindName('BadgeText')
            $text.Text = $Badge
            if ($Icon) { $text.FontFamily = $script:App.Window.Resources['Icon'] } else { $text.FontFamily = $script:App.Window.Resources['Sign']; $text.FontWeight = 'Bold'; $text.FontSize = 15 }
        }
    }
    [void]$script:App.Part.Cards.Children.Add($card)
}

function Get-FindingMore {
    param($Finding)

    $lines = @()
    if ($Finding.Target) { $lines += [string]$Finding.Target }
    if ($Finding.Detail) { $lines += [string]$Finding.Detail }
    if ($Finding.Evidence) { $lines += ('Evidence: ' + $Finding.Evidence) }
    if ($Finding.Removable) { $lines += ('What happens: ' + $Finding.ActionLabel) }
    return ($lines -join "`n")
}

function Update-AppSelection {
    $count = @($script:App.Cards | Where-Object { $_.IsChecked }).Count
    $button = $script:App.Part.ResultMain
    $button.Content = 'Nothing ticked'
    if ($count -gt 0) { $button.Content = 'Fix ' + (Get-CountText $count 'item' 'items') }
    $button.IsEnabled = ($count -gt 0)
}

function Show-AppResult {
    param([string]$Color, [string]$Title, [string]$Text, [string]$Main = '', $OnMain = $null, [string]$Second = '', $OnSecond = $null, [string[]]$Links = @())

    $part = $script:App.Part
    Set-AppColor $Color
    $part.ResultTitle.Text = $Title
    $part.ResultText.Text = $Text
    $part.ResultMain.Content = $Main
    $part.ResultMain.IsEnabled = $true
    $part.ResultMain.Visibility = 'Collapsed'
    if ($Main) { $part.ResultMain.Visibility = 'Visible' }
    $part.ResultSecond.Content = $Second
    $part.ResultSecond.Visibility = 'Collapsed'
    if ($Second) { $part.ResultSecond.Visibility = 'Visible' }
    $script:App.OnMain = $OnMain
    $script:App.OnSecond = $OnSecond

    foreach ($name in @('OpenBackup', 'OpenReport', 'DeleteBackup', 'SaveAccount')) {
        $part[$name].Visibility = 'Collapsed'
        if ($Links -contains $name) { $part[$name].Visibility = 'Visible' }
    }

    $empty = ($part.Cards.Children.Count -eq 0)
    $part.ResultArt.Visibility = 'Collapsed'
    $art = 'LogoDark'
    if ($Color -eq 'Green') { $art = 'LogoCheck' }
    $part.ResultArt.Source = $script:App.Window.Resources[$art]
    $part.ResultScroll.Visibility = 'Visible'
    if ($empty) { $part.ResultArt.Visibility = 'Visible'; $part.ResultScroll.Visibility = 'Collapsed' }
    $part.ResultScroll.ScrollToTop()
    Show-AppView 'ResultView'
}

function Clear-AppCards {
    $script:App.Cards = @()
    $script:App.Part.Cards.Children.Clear()
}

function Show-AppSheet {
    param([string]$Title, [string]$Text, [string]$Accept, [string]$Refuse, $OnYes = $null, $OnNo = $null)

    $part = $script:App.Part
    $part.SheetTitle.Text = $Title
    $part.SheetText.Text = $Text
    $part.SheetText.Visibility = 'Visible'
    if (-not $Text) { $part.SheetText.Visibility = 'Collapsed' }
    $part.SheetYes.Content = $Accept
    $part.SheetNo.Content = $Refuse
    $script:App.OnYes = $OnYes
    $script:App.OnNo = $OnNo
    $part.Sheet.Visibility = 'Visible'
    # The safe answer has the focus, so Enter changes nothing.
    [void]$part.SheetNo.Focus()
}

function Show-AppHome {
    $part = $script:App.Part
    Set-AppColor 'Yellow'
    $part.BackupBar.Visibility = 'Collapsed'
    $part.AdminBar.Visibility = 'Collapsed'
    $manifest = Get-NewestQuarantineManifest
    if ($manifest) {
        $script:App.BackupPath = $manifest.FullName
        $part.BackupText.Text = 'There is a backup from {0}.' -f $manifest.LastWriteTime.ToString('d MMMM yyyy, HH:mm', [Globalization.CultureInfo]::InvariantCulture)
        $part.BackupBar.Visibility = 'Visible'
    }
    if (-not $script:IsAdmin) { $part.AdminBar.Visibility = 'Visible' }
    if ($script:AccountSid) {
        $part.AccountText.Text = 'This checks the account "{0}", because that is the one signed in here.' -f $env:USERNAME
        $part.AccountBar.Visibility = 'Visible'
    }
    Show-AppView 'HomeView'
}

function Show-AppWork {
    param([string]$Title, [string]$Now = 'Getting ready', [switch]$Areas)

    $part = $script:App.Part
    $part.WorkTitle.Text = $Title
    $part.WorkNow.Text = $Now
    $part.WorkClock.Text = '0:00'
    $part.WorkLines.Children.Clear()
    $part.Areas.Visibility = 'Collapsed'
    $part.WorkLog.Visibility = 'Visible'
    if ($Areas) {
        $part.Areas.Visibility = 'Visible'
        $part.WorkLog.Visibility = 'Collapsed'
        $script:App.AreaFound = @{}
        foreach ($entry in $script:AreaList) { Set-AreaTile $entry[0] 'Wait' }
    }
    $script:App.Step = 0
    $script:App.Area = ''
    Show-AppView 'WorkView'
    $script:App.Window.UpdateLayout()
    $part.Fill.BeginAnimation([Windows.FrameworkElement]::WidthProperty, $null)
    $part.Fill.Width = 0
    Set-AppProgress 0
}

function Add-AppLine {
    param([string]$Text, [bool]$Good = $true)

    $block = [Windows.Controls.TextBlock]::new()
    $block.FontSize = 15
    $block.Margin = [Windows.Thickness]::new(2, 0, 14, 9)
    $block.TextTrimming = 'CharacterEllipsis'
    $mark = [Windows.Documents.Run]::new([string][char]$(if ($Good) { 0xE73E } else { 0xE711 }))
    $mark.FontFamily = $script:App.Window.Resources['Icon']
    [void]$block.Inlines.Add($mark)
    [void]$block.Inlines.Add(([Windows.Documents.Run]::new('   ' + $Text)))
    [void]$script:App.Part.WorkLines.Children.Add($block)
    $script:App.Part.WorkLog.ScrollToEnd()
}

# What the engine side can be asked to do. Runs in the second runspace.
function Invoke-UiJob {
    param([string]$Name, $Argument)

    if (-not $script:Ui) { throw 'The window and the scanner lost each other.' }
    switch ($Name) {
        'Scan' {
            $script:Findings.Clear()
            $script:Targets = @{}
            $script:Ui.Findings = @()
            $script:Ui.Since = $null
            if ((Invoke-FullScan) -ne $script:ScanSteps.Count) { throw 'Some checks did not run.' }
            $script:Ui.Findings = $script:Findings.ToArray()
            $script:Ui.Since = $script:InfectionStart
        }
        'Repair' {
            $picked = @($Argument)
            $accepted = @()
            $script:Declined = @{}
            for ($index = 0; $index -lt $script:Findings.Count; $index++) {
                $finding = $script:Findings[$index]
                if (-not $finding.Removable) { continue }
                if ($picked -contains $index) { $accepted += $finding }
                else { $script:Declined[(Get-FindingKey $finding.Rule $finding.Target)] = $true }
            }
            $script:Ui.Outcome = $null
            if ($accepted.Count -eq 0) { throw 'Nothing was selected.' }
            $script:Ui.Outcome = Invoke-Repair -Accepted $accepted
            if (-not $script:Ui.Outcome) { throw 'The removal stopped before it was finished. Restart this PC and check again.' }
        }
        'Restore' {
            $script:RestoreResult = $null
            Invoke-Restore -ManifestPath $Argument
            $script:Ui.Outcome = $script:RestoreResult
            $script:Actions.Clear()
        }
        'Delete' { [void](Remove-QuarantineRun); $script:Actions.Clear() }
        'Recovery' { $script:Ui.Recovery = Write-RecoveryGuide }
    }
    $script:Ui.Finished = $Name
}

function Start-AppJob {
    param([string]$Name, $Argument = $null)

    if (-not $script:App.Runspace) {
        $space = [Management.Automation.Runspaces.RunspaceFactory]::CreateRunspace()
        $space.ApartmentState = 'STA'
        $space.ThreadOptions = 'ReuseThread'
        $space.Open()
        $script:App.Runspace = $space
        $loader = [powershell]::Create()
        $loader.Runspace = $space
        [void]$loader.AddScript('param($Path, $Shared) . $Path; $script:Ui = $Shared; $script:CanPrompt = $true').AddArgument($script:EnginePath).AddArgument($script:Ui)
        [void]$loader.Invoke()
        $loader.Dispose()
    }
    $shell = [powershell]::Create()
    $shell.Runspace = $script:App.Runspace
    [void]$shell.AddCommand('Invoke-UiJob').AddParameter('Name', $Name).AddParameter('Argument', $Argument)
    $script:App.JobName = $Name
    $script:Ui.Finished = ''
    $script:App.Started = Get-Date
    $script:App.Job = @{ Shell = $shell; Wait = $shell.BeginInvoke() }
}

function Start-AppScan {
    Set-AppColor 'Yellow'
    Show-AppWork 'Checking this PC' -Areas
    Start-AppJob 'Scan'
}

function Start-AppRepair {
    $picked = @()
    for ($index = 0; $index -lt $script:Ui.Findings.Count; $index++) {
        foreach ($card in $script:App.Cards) {
            if ($card.IsChecked -and [object]::ReferenceEquals($card.Tag, $script:Ui.Findings[$index])) { $picked += $index }
        }
    }
    if ($picked.Count -eq 0) { return }
    $script:App.Total = $picked.Count
    Set-AppColor 'Red'
    Show-AppWork 'Cleaning up' 'Every item gets a backup first.'
    Start-AppJob 'Repair' $picked
}

function Start-AppRestore {
    Set-AppColor 'Yellow'
    Show-AppWork 'Putting everything back'
    $script:App.Total = [Math]::Max(1, @(Import-Csv -LiteralPath $script:App.BackupPath).Count)
    Start-AppJob 'Restore' $script:App.BackupPath
}

function Open-InExplorer {
    param([string]$Path)
    # Explorer opens it as the normal user, not with the rights of this tool.
    if ($Path) { try { Start-Process -FilePath 'explorer.exe' -ArgumentList ('"{0}"' -f $Path) -ErrorAction Stop } catch { } }
}

function Show-ScanResult {
    $findings = @($script:Ui.Findings)
    $fix    = @($findings | Where-Object { (Get-FindingTier $_) -eq 'Fix' })
    $review = @($findings | Where-Object { (Get-FindingTier $_) -eq 'Review' })
    $traces = @($findings | Where-Object { (Get-FindingTier $_) -eq 'Trace' })
    $stuck  = @($findings | Where-Object { -not $_.Removable -and $_.Severity -eq 'High' })
    $notes  = @($findings | Where-Object { -not $_.Removable -and $_.Severity -ne 'High' })

    Clear-AppCards
    $threats = @($fix) + @($stuck)
    if ($threats.Count -gt 0) {
        Add-AppHeading 'The infection'
        foreach ($item in $fix) { Add-AppCard -Title $item.Title -Place (Format-ShortPath $item.Target) -More (Get-FindingMore $item) -Finding $item -Picked }
        foreach ($item in $stuck) { Add-AppCard -Title $item.Title -Place (Format-ShortPath $item.Target) -More (Get-FindingMore $item) -Badge '!' }
    }
    if ($review.Count -gt 0) {
        Add-AppHeading 'Could be yours' 'Tick only what you do not recognise.'
        foreach ($item in $review) { Add-AppCard -Title $item.Title -Place (Format-ShortPath $item.Target) -More (Get-FindingMore $item) -Finding $item }
    }
    if ($traces.Count -gt 0) {
        Add-AppHeading 'Old traces' 'Harmless on their own.'
        foreach ($item in $traces) { Add-AppCard -Title $item.Title -Place (Format-ShortPath $item.Target) -More (Get-FindingMore $item) -Finding $item -Picked }
    }
    if ($notes.Count -gt 0) {
        Add-AppHeading 'Good to know'
        foreach ($item in $notes) { Add-AppCard -Title $item.Title -Place (Format-ShortPath $item.Target) -More (Get-FindingMore $item) -Badge 'i' }
    }

    $repair = { Start-AppRepair }
    $close  = { $script:App.Window.Close() }
    $clipboard = @($fix | Where-Object { $_.Action -ne 'ClearClipboard' }).Count -eq 0
    $caught = Get-CaughtDate $findings
    if ($threats.Count -gt 0) {
        $title = (Get-CountText $threats.Count 'threat found' 'threats found')
        $text = 'A backup is made before anything is removed, so you can undo it.'
        if ($script:Ui.Since) { $text = 'It got in on {0}. ' -f (Get-DateText $script:Ui.Since) + $text }
        if ($fix.Count -gt 0 -and $stuck.Count -eq 0 -and $clipboard) {
            $title = 'Do not paste it'
            $text = 'A scam command is waiting on your clipboard. It does nothing until you paste it. Clear it here.'
        }
        Show-AppResult -Color 'Red' -Title $title -Text $text -Main 'Fix' -OnMain $repair -Second 'Not now' -OnSecond { Show-AppHome }
        Update-AppSelection
    } elseif ($caught) {
        # The PC can be clean and the account gone, because a stealer needs seconds.
        $title = 'Clean now. And your accounts?'
        $text = 'Windows Defender caught a password stealer here on {0}. If you opened it before that, your logins are stolen. Changed them all since then? Then you are done.' -f (Get-DateText $caught)
        if (@($findings | Where-Object { $_.Rule -eq 'DEFENDER-HISTORY' -and $_.Data.Running }).Count -gt 0) {
            $title = 'Save your accounts'
            $text = 'A password stealer was running here when Windows Defender caught it on {0}. This PC looks clean now, but what it took still works. Changed everything since then? Then you are done.' -f (Get-DateText $caught)
        }
        $main = 'Save my account'; $next = { Start-AppJob 'Recovery' }; $second = 'Close'; $after = $close; $links = @()
        if ($script:App.Cards.Count -gt 0) { $main = 'Fix'; $next = $repair; $second = 'Leave everything'; $after = { Show-AppHome }; $links = @('SaveAccount') }
        Show-AppResult -Color 'Yellow' -Title $title -Text $text -Main $main -OnMain $next -Second $second -OnSecond $after -Links $links
        if ($script:App.Cards.Count -gt 0) { Update-AppSelection }
    } elseif ($review.Count -gt 0) {
        $text = '{0} things deserve a look. They can be yours, so nothing is ticked.' -f $review.Count
        if ($review.Count -eq 1) { $text = 'One thing deserves a look. It can be yours, so it is not ticked.' }
        Show-AppResult -Color 'Yellow' -Title 'No sign of the scam' -Text $text -Main 'Fix' -OnMain $repair -Second 'Leave everything' -OnSecond { Show-AppHome } -Links 'SaveAccount'
        Update-AppSelection
    } elseif ($traces.Count -gt 0) {
        Show-AppResult -Color 'Green' -Title 'Nothing active' -Text 'No malware is running from here. Only old traces are left, and you can wipe them.' -Main 'Fix' -OnMain $repair -Second 'Leave them' -OnSecond { Show-AppHome } -Links 'SaveAccount'
        Update-AppSelection
    } else {
        Show-AppResult -Color 'Green' -Title 'This PC is clean' -Text 'Your account still sends the scam? Then somebody else is logged in to it. Throw them out.' -Main 'Save my account' -OnMain { Start-AppJob 'Recovery' } -Second 'Close' -OnSecond $close
    }
}

function Show-RepairResult {
    $outcome = $script:Ui.Outcome
    $close = { $script:App.Window.Close() }
    Clear-AppCards
    $links = @('OpenBackup', 'OpenReport', 'DeleteBackup')
    if (-not $outcome.Clean) {
        if ($outcome.Remaining.Count -gt 0) {
            Add-AppHeading 'Still here'
            foreach ($item in $outcome.Remaining) { Add-AppCard -Title $item.Title -Place (Format-ShortPath $item.Target) -More $item.Detail -Badge '!' }
        }
    } elseif ($outcome.Infected) {
        Add-AppHeading 'Now save your accounts' 'They were stolen before the cleanup.'
        $number = 1
        Add-AppCard -Title 'Restart this PC' -Badge ([string]$number)
        if ($outcome.Wallet) { $number++; Add-AppCard -Title 'Move your crypto to a new wallet' -More 'Do it first, on a clean device. The wallet program was changed to steal the recovery phrase.' -Badge ([string]$number) -Open }
        if ($outcome.Reinstall) { $number++; Add-AppCard -Title 'Install Discord again' -More 'A part of it was replaced by the malware. Get it from discord.com.' -Badge ([string]$number) -Open }
        $number++; Add-AppCard -Title 'Change your passwords from your phone' -More 'Email first, then Discord.' -Badge ([string]$number) -Open
        $number++; Add-AppCard -Title 'Log out every device on Discord' -More 'Settings, Devices. A new password alone does not throw the thief out.' -Badge ([string]$number) -Open
        $number++; Add-AppCard -Title 'Check your ignored friends' -More 'Settings, Content & Social. The spam bot hides them so you miss their warnings.' -Badge ([string]$number) -Open
    }
    if ($outcome.Lines.Count -gt 0) {
        Add-AppHeading 'What was done'
        foreach ($line in $outcome.Lines) {
            $sign = [string][char]0xE73E
            if (-not $line.Good) { $sign = [string][char]0xE711 }
            Add-AppCard -Title $line.Title -Place $line.Place -More $line.Note -Badge $sign -Icon
        }
    }

    if (-not $outcome.Clean) {
        $title = 'Not finished'
        $text = 'Restart this PC, then check again.'
        if ($outcome.Remaining.Count -gt 0) { $title = Get-CountText $outcome.Remaining.Count 'item is still here' 'items are still here' }
        Show-AppResult -Color 'Red' -Title $title -Text $text -Main 'Check again' -OnMain { Start-AppScan } -Second 'Close' -OnSecond $close -Links $links
    } elseif ($outcome.High -gt 0) {
        Show-AppResult -Color 'Yellow' -Title 'Done, with leftovers' -Text ((Get-CountText $outcome.High 'threat is' 'threats are') + ' still on this PC, because you kept it or it has no safe automatic fix.') -Main 'Check again' -OnMain { Start-AppScan } -Second 'Close' -OnSecond $close -Links $links
    } else {
        $text = '{0} handled. {1} checks ran again and found nothing.' -f (Get-CountText $outcome.Handled 'item' 'items'), $outcome.Checks
        $main = ''; $next = $null
        if ($outcome.Infected) { $main = 'Open the checklist'; $next = { Open-InExplorer $script:Ui.Outcome.Guide } }
        Show-AppResult -Color 'Green' -Title 'All gone' -Text $text -Main $main -OnMain $next -Second 'Close' -OnSecond $close -Links $links
    }
}

function Show-RestoreResult {
    $outcome = $script:Ui.Outcome
    Clear-AppCards
    $title = 'Nothing to put back'
    $text = 'The backup is empty or gone.'
    if ($outcome) {
        $title = Get-CountText $outcome.Restored 'item is back' 'items are back'
        $text = 'Everything is where it was before. If it was malware, it can start again.'
        if ($outcome.Failed -gt 0) {
            $text = (Get-CountText $outcome.Failed 'item' 'items') + ' could not be put back. The backup folder was kept.'
            foreach ($line in $outcome.Lines) { Add-AppCard -Title $line.Place -More $line.Note -Badge '!' -Open }
        }
    }
    Show-AppResult -Color 'Yellow' -Title $title -Text $text -Main 'Check this PC' -OnMain { Start-AppScan } -Second 'Close' -OnSecond { $script:App.Window.Close() }
}

function Show-AppError {
    param([string]$Message)
    Clear-AppCards
    Add-AppCard -Title 'What Windows said' -More $Message -Badge '!' -Open
    Show-AppResult -Color 'Yellow' -Title 'That did not work' -Text 'Restart this PC and try again. If it keeps happening, report it on GitHub with the text on the right.' -Main 'Try again' -OnMain { Show-AppHome } -Second 'Close' -OnSecond { $script:App.Window.Close() }
}

function Complete-AppJob {
    $job = $script:App.Job
    $script:App.Job = $null
    $message = ''
    try { [void]$job.Shell.EndInvoke($job.Wait) } catch { $message = $_.Exception.Message }
    $job.Shell.Dispose()
    if ($script:App.Closing) { return }
    # A job that stopped halfway must never look like a clean result.
    if (-not $message -and $script:Ui.Finished -ne $script:App.JobName) { $message = 'The work stopped before it was finished.' }
    if ($message) { Show-AppError $message; return }

    switch ($script:App.JobName) {
        'Scan'     { Show-ScanResult }
        'Repair'   { Show-RepairResult }
        'Restore'  { Show-RestoreResult }
        'Delete'   {
            foreach ($name in @('OpenBackup', 'OpenReport', 'DeleteBackup')) { $script:App.Part[$name].Visibility = 'Collapsed' }
            $script:App.Part.ResultText.Text = 'The backup is deleted. The files are gone for good.'
        }
        'Recovery' {
            if ($script:Ui.Recovery) {
                $script:App.Part.ResultText.Text = 'Your checklist is open in the browser. Follow it from your phone or another PC.'
                Open-InExplorer $script:Ui.Recovery
            } else { $script:App.Part.ResultText.Text = 'The checklist could not be saved.' }
        }
    }
}

function Receive-UiEvent {
    param($Message)

    $part = $script:App.Part
    $data = $Message.Data
    switch ($Message.Kind) {
        'Step' {
            # An area is done once none of the remaining checks belongs to it.
            $last = $script:App.Area
            $script:App.Step = $data
            $script:App.StepStart = Get-Date
            $rest = @()
            if ($data -lt $script:ScanSteps.Count) { $rest = @($script:ScanSteps[$data..($script:ScanSteps.Count - 1)] | ForEach-Object { $_[1] }) }
            if ($last -and $rest[0] -ne $last) {
                $state = 'Clean'
                if ($script:App.AreaFound[$last]) { $state = 'Found' }
                if ($rest -contains $last -and $state -eq 'Clean') { $state = 'Wait' }
                if ($state -eq 'Found' -and -not $script:App.AreaFound[$last + '!']) { $state = 'Note' }
                Set-AreaTile $last $state
            }
            $script:App.Area = ''
            if ($rest.Count -gt 0) { $script:App.Area = $rest[0]; Set-AreaTile $rest[0] 'Now' }
        }
        'Check'   { $part.WorkNow.Text = $data }
        'Finding' {
            $area = $script:App.Area
            if ($area -and ($data.Removable -or $data.Severity -eq 'High')) {
                $script:App.AreaFound[$area] = [int]$script:App.AreaFound[$area] + 1
                if ((Get-FindingTier $data) -eq 'Fix' -or $data.Severity -eq 'High') { $script:App.AreaFound[$area + '!'] = 1 }
            }
        }
        'Action'  {
            Add-AppLine ($data.Title + '  ' + $data.Place) $data.Good
            $script:App.Step++
            Set-AppProgress (0.45 * $script:App.Step / [Math]::Max(1, $script:App.Total))
        }
        'Info'    { Add-AppLine $data }
        'Verify'  {
            $part.WorkTitle.Text = 'Checking again'
            $part.WorkNow.Text = $data.Name
            Set-AppProgress (0.45 + 0.55 * $data.Share)
        }
        'Restore' {
            $part.WorkNow.Text = $data
            $script:App.Step++
            Set-AppProgress ($script:App.Step / $script:App.Total)
        }
        'Ask'     {
            Show-AppSheet -Title $data.Question -Text '' -Accept 'Yes' -Refuse 'No' -OnYes { $script:Ui.Answer = 'Y'; [void]$script:Ui.Reply.Set() } -OnNo { $script:Ui.Answer = 'N'; [void]$script:Ui.Reply.Set() }
        }
    }
}

function Update-App {
    $message = $null
    while ($script:Ui.Queue.TryDequeue([ref]$message)) { Receive-UiEvent $message }
    if (-not $script:App.Job) { return }

    $passed = (Get-Date) - $script:App.Started
    $script:App.Part.WorkClock.Text = '{0}:{1:00}' -f [int][Math]::Floor($passed.TotalMinutes), $passed.Seconds
    if ($script:App.JobName -eq 'Scan' -and $script:App.StepStart) {
        # Shares of the usual time. Inside a check the bar creeps, never jumps.
        $done = 0.0; $all = 0.0; $current = 1.0
        for ($index = 0; $index -lt $script:ScanSteps.Count; $index++) {
            $weight = [double]$script:ScanSteps[$index][2]
            $all += $weight
            if ($index -lt $script:App.Step) { $done += $weight } elseif ($index -eq $script:App.Step) { $current = $weight }
        }
        $inside = ((Get-Date) - $script:App.StepStart).TotalSeconds
        $creep = 1 - [Math]::Exp(-1.6 * $inside / $current)
        if ($script:App.Step -ge $script:ScanSteps.Count) { $current = 0 }
        Set-AppProgress (($done + $current * $creep) / $all)
        if ($script:Ui.Files -gt 0) { $script:App.Part.WorkNow.Text = 'Looking through your folders: {0:N0} files' -f $script:Ui.Files }
    }
    if ($script:App.Job.Wait.IsCompleted) {
        while ($script:Ui.Queue.TryDequeue([ref]$message)) { Receive-UiEvent $message }
        Complete-AppJob
    }
}

function Show-AppWindow {
    try {
        $script:Ui = [hashtable]::Synchronized(@{
            Queue = New-Object 'System.Collections.Concurrent.ConcurrentQueue[object]'
            Reply = New-Object Threading.AutoResetEvent $false
            Answer = 'N'; Findings = @(); Since = $null; Outcome = $null; Recovery = ''; Files = 0; Finished = ''
        })
        $window = New-AppWindow
    } catch {
        $script:Ui = $null
        Write-InfoLine ('The window could not open, so this is the text version. ' + $_.Exception.Message) 'Yellow'
        return $false
    }

    $part = $script:App.Part
    $part.Minimize.add_Click({ $script:App.Window.WindowState = 'Minimized' })
    $part.CloseWindow.add_Click({ $script:App.Window.Close() })
    $part.Scan.add_Click({ Start-AppScan })
    $part.ResultMain.add_Click({ if (-not $script:App.Job -and $script:App.OnMain) { & $script:App.OnMain } })
    $part.ResultSecond.add_Click({ if (-not $script:App.Job -and $script:App.OnSecond) { & $script:App.OnSecond } })
    $part.SaveAccount.add_Click({ if (-not $script:App.Job) { Start-AppJob 'Recovery' } })
    $part.OpenBackup.add_Click({ Open-InExplorer $script:Ui.Outcome.Folder })
    $part.OpenReport.add_Click({ Open-InExplorer $script:Ui.Outcome.Report })
    $part.DeleteBackup.add_Click({
        Show-AppSheet -Title 'Delete the backup for good?' -Text 'There is no undo. Wait until you know that everything on this PC still works.' -Accept 'Delete it' -Refuse 'Keep it' -OnYes { Start-AppJob 'Delete' }
    })
    $part.Restore.add_Click({
        Show-AppSheet -Title 'Put everything back?' -Text 'This undoes the last cleanup. If it was malware, it comes back too.' -Accept 'Put it back' -Refuse 'Cancel' -OnYes { Start-AppRestore }
    })
    $part.Elevate.add_Click({ if (Start-Elevated -Minimized) { $script:App.Window.Close() } })
    $part.SheetYes.add_Click({ $script:App.Part.Sheet.Visibility = 'Collapsed'; $next = $script:App.OnYes; if ($next) { & $next } })
    $part.SheetNo.add_Click({ $script:App.Part.Sheet.Visibility = 'Collapsed'; $next = $script:App.OnNo; if ($next) { & $next } })
    $window.add_StateChanged({
        # A maximized window reaches a few pixels past the screen.
        $edge = 0
        if ($script:App.Window.WindowState -eq 'Maximized') { $edge = 7 }
        $script:App.Part.Root.Margin = [Windows.Thickness]::new($edge)
    })
    $window.add_Closing({
        param($source, $closing)
        if ($script:App.Job -and @('Repair', 'Restore', 'Delete') -contains $script:App.JobName) {
            # Half a removal is worse than none.
            $closing.Cancel = $true
            $script:App.Part.WorkNow.Text = 'Almost done. The window can be closed in a moment.'
            return
        }
        $script:App.Closing = $true
    })

    if ([Windows.SystemParameters]::ClientAreaAnimation) {
        $roll = [Windows.Media.Animation.DoubleAnimation]::new(0, 48, ([Windows.Duration]::new([TimeSpan]::FromMilliseconds(1100))))
        $roll.RepeatBehavior = [Windows.Media.Animation.RepeatBehavior]::Forever
        $part.TapeMove.BeginAnimation([Windows.Media.TranslateTransform]::XProperty, $roll)
    }

    $timer = [Windows.Threading.DispatcherTimer]::new()
    $timer.Interval = [TimeSpan]::FromMilliseconds(120)
    $timer.add_Tick({
        try { Update-App } catch { if (-not $script:App.Reported) { $script:App.Reported = $true; Show-AppError $_.Exception.Message } }
    })
    $timer.Start()
    Show-AppHome
    [void]$window.ShowDialog()
    $timer.Stop()
    if ($script:App.Job) { try { [void]$script:App.Job.Shell.BeginStop($null, $null) } catch { } }
    return $true
}

#endregion

#region main

function Invoke-FullScan {
    $script:Verification = $null
    $number = 0
    foreach ($step in $script:ScanSteps) {
        Send-UiEvent 'Step' $number
        [void](& $step[0])
        $number++
    }
    Send-UiEvent 'Step' $number
    return $number
}

function Start-Elevated {
    param([switch]$Minimized)

    $options = @{
        FilePath         = 'powershell.exe'
        Verb             = 'RunAs'
        ArgumentList     = '-NoProfile -ExecutionPolicy Bypass -File "{0}"' -f $script:EnginePath
        WorkingDirectory = (Split-Path -Parent $script:EnginePath)
        ErrorAction      = 'Stop'
    }
    if ($Minimized) { $options.WindowStyle = 'Minimized' }
    try { Start-Process @options; return $true } catch { return $false }
}

function Invoke-Main {
    $useWindow = $script:CanPrompt -and (Test-WindowSupport)

    if (-not $script:IsAdmin -and $script:CanPrompt) {
        Write-Host ''
        Write-Host '  Asking Windows for administrator rights...' -ForegroundColor Gray
        if (Start-Elevated -Minimized:$useWindow) { exit 0 }
        Write-Host '  No admin rights. I will skip the checks that need them.' -ForegroundColor Yellow
    }

    if ($useWindow) {
        Write-Host ''
        Write-Host '  MrBeast Discord Scam Remover is open in its own window.' -ForegroundColor Gray
        Write-Host '  Closing this one closes the tool.' -ForegroundColor DarkGray
        if (Show-AppWindow) { exit 0 }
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

    [void](Invoke-FullScan)

    Write-Summary

    $active = @($script:Findings | Where-Object { $_.Removable })
    $traces = @($script:Findings | Where-Object { $_.Rule -eq 'PREFETCH' })

    if ($active.Count -gt 0) {
        Invoke-Quarantine
    } elseif ($script:Findings.Count -gt 0 -and -not (Get-CaughtDate $script:Findings)) {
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

    Show-RecoveryOffer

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

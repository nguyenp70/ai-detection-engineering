"""Synthetic benign Windows events for false-positive measurement (benign baseline B).

The generator simulates a small fictional office fleet (Contoso, the usual Microsoft example
company) for a number of working days. It writes events for the four log sources the rules
use, with the field names of ``dac.events.SCHEMAS``. Besides everyday user and system
activity, it includes the admin, management-agent and software-updater behavior that the
rules' false-positive notes predict, at the rates in ``WORKSTATION_RATES`` and
``SERVER_RATES``.

The output is deterministic: the same seed and fleet give the same events in the same order,
on any machine, because all randomness comes from one ``random.Random(seed)`` and nothing
depends on the clock or on set ordering.

Limits: the generator measures only what it was written to generate. Its rates are
assumptions, not observations, so its false-positive counts show which rules react to the
modeled behavior and how strongly, not how noisy a rule would be in a real network. See
``reports/benign_baselines.md``.
"""
from __future__ import annotations

import base64
import hashlib
import json
import math
import random
from collections.abc import Iterator
from dataclasses import dataclass, field
from pathlib import Path

import duckdb

from dac.events import EVENT_ID_COLUMN, SCHEMAS

DEFAULT_SEED = 1337
# Column added to loaded tables: the behavior that produced each event.
BEHAVIOR_COLUMN = "_behavior"

DOMAIN = "CONTOSO"
DOMAIN_FQDN = "contoso.local"
FILE_SERVER = "fs01.contoso.local"
DOMAIN_SID = "S-1-5-21-1004336348-1177238915-682003330"
SYSTEM_USER = "NT AUTHORITY\\SYSTEM"
SECURITY_PROVIDER = "Microsoft-Windows-Security-Auditing"
EVENTLOG_PROVIDER = "Microsoft-Windows-Eventlog"

# Expected occurrences per host per working day. These are the generator's assumptions,
# chosen to resemble a small office; every false-positive count in baseline B follows from
# them. Counts per day are drawn from a Poisson distribution with these means.
WORKSTATION_RATES: dict[str, float] = {
    "user_app_launch": 25.0,
    "system_background": 20.0,
    "everyday_admin_command": 1.0,
    "updater_check": 2.0,
    "whoami_no_privilege_flag": 0.2,
    "office_open_with_dialog": 0.1,
    "process_access_background": 12.0,
    "lsass_access_without_vm_read": 1.5,
    "lsass_access_filtered_os_or_defender": 6.0,
    "inventory_agent_lsass_scan": 1.0,
    "registry_background": 15.0,
    "run_key_program_files_app": 0.05,
    "run_key_per_user_app": 0.4,
    "run_key_programdata_agent": 0.02,
    "schtasks_updater_per_user_task": 0.05,
    "certutil_installer_decode": 0.02,
    "security_background": 10.0,
}
# Only on the IT staff workstations.
IT_WORKSTATION_RATES: dict[str, float] = {
    "helpdesk_domain_user_lookup": 6.0,
    "admin_whoami_troubleshooting": 1.0,
    "admin_local_group_grant": 0.2,
    "admin_certutil_crl_fetch": 0.2,
}
# Only on the finance workstations.
FINANCE_WORKSTATION_RATES: dict[str, float] = {
    "excel_macro_shell": 1.0,
}
# Only for users of the legacy intranet timesheet application.
TIMESHEET_USER_RATES: dict[str, float] = {
    "intranet_hta_app": 1.0,
}
SERVER_RATES: dict[str, float] = {
    "system_background": 15.0,
    "everyday_admin_command": 2.0,
    "rmm_agent_encoded_powershell": 4.0,
    "process_access_background": 10.0,
    "lsass_access_without_vm_read": 1.0,
    "lsass_access_filtered_os_or_defender": 8.0,
    "inventory_agent_lsass_scan": 1.0,
    "backup_agent_lsass_access": 1.0,
    "nightly_backup_reg_save": 1.0,
    "nightly_log_export": 1.0,
    "registry_background": 10.0,
    "admin_maintenance_task": 0.1,
    "legacy_wmic_admin_script": 0.2,
    "provisioning_local_account": 0.05,
    "security_background": 30.0,
}
# Interactive logons per workstation per day, drawn uniformly. Each one runs the domain
# logon script.
LOGONS_PER_DAY = (1, 3)
# One workstation in the fleet is re-imaged during the simulated period. The image
# preparation script clears the event logs (see the wevtutil and Security 1102 rules).
REIMAGED_HOSTS = 1

FIRST_NAMES = (
    "alex", "blair", "casey", "dana", "eli", "frankie", "gray", "harper", "indy", "jordan",
    "kai", "logan", "morgan", "noel", "oakley", "parker", "quinn", "reese", "sage", "taylor",
)
LAST_NAMES = (
    "adams", "baker", "chen", "diaz", "evans", "fischer", "garcia", "hughes", "ito", "jensen",
    "khan", "lopez", "moreau", "novak", "okafor", "patel", "rossi", "silva", "tanaka", "weber",
)


@dataclass(frozen=True)
class Proc:
    """A process as Sysmon records it: image path, PE original file name, command line."""

    image: str
    original_file_name: str
    command_line: str


@dataclass(frozen=True)
class Host:
    name: str
    kind: str  # "workstation" or "server"
    user: str  # primary user, without the domain
    rid: int  # relative ID of the primary user's SID
    roles: frozenset[str] = frozenset()
    # Per-user autostart apps the user has installed, from PER_USER_APPS.
    apps: tuple[tuple[str, str, str], ...] = ()

    @property
    def account(self) -> str:
        return f"{DOMAIN}\\{self.user}"

    @property
    def sid(self) -> str:
        return f"{DOMAIN_SID}-{self.rid}"

    @property
    def profile(self) -> str:
        return f"C:\\Users\\{self.user}"


@dataclass(frozen=True)
class Fleet:
    """Size of the simulated fleet and period."""

    workstations: int = 40
    servers: int = 5
    days: int = 5
    it_workstations: int = 3
    finance_workstations: int = 5
    timesheet_users: int = 8


@dataclass(frozen=True)
class BenignEvent:
    """One generated event: its log source (a ``dac.events.SCHEMAS`` key), the behavior that
    produced it, and its fields."""

    logsource: str
    behavior: str
    fields: dict[str, str | int] = field(hash=False)


# Common processes.
WINDOWS = "C:\\Windows"
SYSTEM32 = f"{WINDOWS}\\System32"
CMD_IMAGE = f"{SYSTEM32}\\cmd.exe"
POWERSHELL_IMAGE = f"{SYSTEM32}\\WindowsPowerShell\\v1.0\\powershell.exe"
SERVICES = Proc(f"{SYSTEM32}\\services.exe", "services.exe", f"{SYSTEM32}\\services.exe")
SVCHOST_DCOM = Proc(f"{SYSTEM32}\\svchost.exe", "svchost.exe", f"{SYSTEM32}\\svchost.exe -k DcomLaunch -p")
SVCHOST_SCHEDULE = Proc(f"{SYSTEM32}\\svchost.exe", "svchost.exe", f"{SYSTEM32}\\svchost.exe -k netsvcs -p -s Schedule")
WINLOGON = Proc(f"{SYSTEM32}\\winlogon.exe", "WINLOGON.EXE", "winlogon.exe")
USERINIT = Proc(f"{SYSTEM32}\\userinit.exe", "USERINIT.EXE", f"{SYSTEM32}\\userinit.exe")
EXPLORER = Proc(f"{WINDOWS}\\explorer.exe", "EXPLORER.EXE", f"{WINDOWS}\\Explorer.EXE")
MSMPENG_PLATFORM = "C:\\ProgramData\\Microsoft\\Windows Defender\\Platform\\4.18.24090.11-0"
MSMPENG = Proc(f"{MSMPENG_PLATFORM}\\MsMpEng.exe", "MsMpEng.exe", f'"{MSMPENG_PLATFORM}\\MsMpEng.exe"')
CONTOSO_AGENT_DIR = "C:\\Program Files\\Contoso\\Endpoint Agent"
RMM_AGENT = Proc(f"{CONTOSO_AGENT_DIR}\\ContosoAgent.exe", "ContosoAgent.exe", f'"{CONTOSO_AGENT_DIR}\\ContosoAgent.exe" -service')
INVENTORY_AGENT = "C:\\Program Files\\Contoso\\Inventory\\InvAgent.exe"
BACKUP_AGENT_DIR = "C:\\Program Files\\Contoso\\Backup"
BACKUP_AGENT = Proc(f"{BACKUP_AGENT_DIR}\\BackupAgent.exe", "BackupAgent.exe", f'"{BACKUP_AGENT_DIR}\\BackupAgent.exe" -service')
LSASS = f"{SYSTEM32}\\lsass.exe"

# The domain logon script, run by userinit.exe at every interactive logon. It records the
# user's group memberships with whoami and maps drives from them.
LOGON_SCRIPT = f"\\\\{DOMAIN_FQDN}\\NETLOGON\\logon.cmd"
# The finance department's older script reads whoami output in a for /f loop, so cmd.exe runs
# whoami through a child "cmd.exe /c" instead of directly.
FINANCE_LOGON_SCRIPT = f"\\\\{DOMAIN_FQDN}\\NETLOGON\\finance_drives.cmd"
# A Group Policy logon script for printer mapping, which runs from SYSVOL.
GPO_SCRIPTS_DIR = (
    f"\\\\{DOMAIN_FQDN}\\SysVol\\{DOMAIN_FQDN}\\Policies\\"
    "{6AC1786C-016F-11D2-945F-00C04FB984F9}\\User\\Scripts\\Logon"
)
GPO_LOGON_SCRIPT = f"{GPO_SCRIPTS_DIR}\\printers.bat"

# Per-user apps that install under AppData and start from the user's Run key. They rewrite
# their Run value when they install or update.
PER_USER_APPS: tuple[tuple[str, str, str], ...] = (
    # (Run value name, path under the profile, arguments)
    ("com.squirrel.Teams.Teams", "AppData\\Local\\Microsoft\\Teams\\Update.exe", '--processStart "Teams.exe" --process-start-args "--system-initiated"'),
    ("Spotify", "AppData\\Roaming\\Spotify\\Spotify.exe", "--autostart --minimized"),
    ("ZoomAutoStart", "AppData\\Roaming\\Zoom\\bin\\Zoom.exe", "--autostart"),
    ("com.squirrel.slack.slack", "AppData\\Local\\slack\\slack.exe", "--process-start-args --startup"),
    ("Discord", "AppData\\Local\\Discord\\Update.exe", "--processStart Discord.exe"),
    ("OneDrive", "AppData\\Local\\Microsoft\\OneDrive\\OneDrive.exe", "/background"),
)

OFFICE = "C:\\Program Files\\Microsoft Office\\root\\Office16"
OUTLOOK = Proc(f"{OFFICE}\\OUTLOOK.EXE", "Outlook.exe", f'"{OFFICE}\\OUTLOOK.EXE"')
# {profile} is replaced with the user's profile folder.
EXCEL = Proc(f"{OFFICE}\\EXCEL.EXE", "Excel.exe", f'"{OFFICE}\\EXCEL.EXE" "{{profile}}\\Documents\\budget.xlsx"')
USER_APPS: tuple[Proc, ...] = (
    Proc("C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe", "chrome.exe", '"C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe"'),
    Proc("C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe", "msedge.exe", '"C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe" --profile-directory=Default'),
    OUTLOOK,
    Proc(f"{OFFICE}\\WINWORD.EXE", "WinWord.exe", f'"{OFFICE}\\WINWORD.EXE" /n "{{profile}}\\Documents\\notes.docx"'),
    EXCEL,
    Proc(f"{SYSTEM32}\\notepad.exe", "NOTEPAD.EXE", f'"{SYSTEM32}\\notepad.exe" "{{profile}}\\Desktop\\todo.txt"'),
    Proc("C:\\Program Files\\Adobe\\Acrobat DC\\Acrobat\\Acrobat.exe", "Acrobat.exe", '"C:\\Program Files\\Adobe\\Acrobat DC\\Acrobat\\Acrobat.exe" "{profile}\\Downloads\\invoice.pdf"'),
    Proc(f"{SYSTEM32}\\mstsc.exe", "mstsc.exe", f'"{SYSTEM32}\\mstsc.exe" /v:srv02.contoso.local'),
    Proc(f"{SYSTEM32}\\SnippingTool.exe", "SnippingTool.exe", f'"{SYSTEM32}\\SnippingTool.exe"'),
    Proc(f"{SYSTEM32}\\Taskmgr.exe", "Taskmgr.exe", f'"{SYSTEM32}\\Taskmgr.exe" /4'),
)

BROWSER_CHILD_TYPES = ("renderer", "gpu-process", "utility --utility-sub-type=network.mojom.NetworkService")

# (child, parent) pairs started by Windows itself.
SYSTEM_BACKGROUND: tuple[tuple[Proc, Proc], ...] = (
    (Proc(f"{SYSTEM32}\\taskhostw.exe", "taskhostw.exe", "taskhostw.exe -RegisterDevice -ProtectionStateChanged -FreeNetworkOnly"), SVCHOST_SCHEDULE),
    (Proc(f"{SYSTEM32}\\backgroundTaskHost.exe", "backgroundTaskHost.exe", f'"{SYSTEM32}\\backgroundTaskHost.exe" -ServerName:BackgroundTaskHost.WebAccountProvider'), SVCHOST_DCOM),
    (Proc(f"{SYSTEM32}\\RuntimeBroker.exe", "RuntimeBroker.exe", f"{SYSTEM32}\\RuntimeBroker.exe -Embedding"), SVCHOST_DCOM),
    (Proc(f"{SYSTEM32}\\dllhost.exe", "dllhost.exe", f"{SYSTEM32}\\dllhost.exe /Processid:{{AB8902B4-09CA-4BB6-B78D-A8F59079A8D5}}"), SVCHOST_DCOM),
    (Proc(f"{SYSTEM32}\\SearchProtocolHost.exe", "SearchProtocolHost.exe", f'"{SYSTEM32}\\SearchProtocolHost.exe" Global\\UsGthrFltPipeMssGthrPipe12_ Global\\UsGthrCtrlFltPipeMssGthrPipe12 1 -2147483646 "Software\\Microsoft\\Windows Search"'), Proc(f"{SYSTEM32}\\SearchIndexer.exe", "SearchIndexer.exe", f"{SYSTEM32}\\SearchIndexer.exe /Embedding")),
    (Proc(f"{SYSTEM32}\\wbem\\WmiPrvSE.exe", "Wmiprvse.exe", f"{SYSTEM32}\\wbem\\wmiprvse.exe -secured -Embedding"), SVCHOST_DCOM),
    (Proc(f"{SYSTEM32}\\usocoreworker.exe", "usocoreworker.exe", f"{SYSTEM32}\\usocoreworker.exe -Embedding"), SVCHOST_DCOM),
    (Proc(f"{SYSTEM32}\\svchost.exe", "svchost.exe", f"{SYSTEM32}\\svchost.exe -k netsvcs -p -s wuauserv"), SERVICES),
    (Proc(f"{SYSTEM32}\\svchost.exe", "svchost.exe", f"{SYSTEM32}\\svchost.exe -k LocalServiceNetworkRestricted -p -s lmhosts"), SERVICES),
    (Proc(f"{SYSTEM32}\\sppsvc.exe", "sppsvc.exe", f"{SYSTEM32}\\sppsvc.exe"), SERVICES),
    (Proc(f"{SYSTEM32}\\gpupdate.exe", "GPUpdate.exe", "gpupdate.exe /target:computer"), Proc(f"{SYSTEM32}\\svchost.exe", "svchost.exe", f"{SYSTEM32}\\svchost.exe -k netsvcs -p -s gpsvc")),
    (Proc(f"{MSMPENG_PLATFORM}\\MpCmdRun.exe", "MpCmdRun.exe", f'"{MSMPENG_PLATFORM}\\MpCmdRun.exe" -SignaturesUpdateService -ScheduleJob -RestrictPrivileges'), MSMPENG),
    (Proc(f"{SYSTEM32}\\rundll32.exe", "RUNDLL32.EXE", f"{SYSTEM32}\\rundll32.exe {SYSTEM32}\\PcaSvc.dll,PcaPatchSdbTask"), SVCHOST_SCHEDULE),
    (Proc(f"{SYSTEM32}\\rundll32.exe", "RUNDLL32.EXE", f"{SYSTEM32}\\rundll32.exe Startupscan.dll,SusRunTask"), SVCHOST_SCHEDULE),
    (Proc(f"{SYSTEM32}\\conhost.exe", "CONHOST.EXE", f"\\??\\{SYSTEM32}\\conhost.exe 0xffffffff -ForceV1"), Proc(CMD_IMAGE, "Cmd.Exe", f"{CMD_IMAGE} /c C:\\ProgramData\\Contoso\\health.cmd")),
    (Proc(f"{SYSTEM32}\\compattelrunner.exe", "CompatTelRunner.exe", f"{SYSTEM32}\\compattelrunner.exe -m:appraiser.dll -f:DoScheduledTelemetryRun"), SVCHOST_SCHEDULE),
)

UPDATERS: tuple[Proc, ...] = (
    Proc("C:\\Program Files (x86)\\Microsoft\\EdgeUpdate\\MicrosoftEdgeUpdate.exe", "msedgeupdate.dll", '"C:\\Program Files (x86)\\Microsoft\\EdgeUpdate\\MicrosoftEdgeUpdate.exe" /ua /installsource scheduler'),
    Proc("C:\\Program Files (x86)\\Google\\Update\\GoogleUpdate.exe", "GoogleUpdate.exe", '"C:\\Program Files (x86)\\Google\\Update\\GoogleUpdate.exe" /ua /installsource scheduler'),
    Proc("C:\\Program Files (x86)\\Common Files\\Adobe\\ARM\\1.0\\AdobeARM.exe", "AdobeARM.exe", '"C:\\Program Files (x86)\\Common Files\\Adobe\\ARM\\1.0\\AdobeARM.exe"'),
    Proc("C:\\Program Files\\Microsoft Office\\root\\Integration\\Integrator.exe", "Integrator.exe", '"C:\\Program Files\\Microsoft Office\\root\\Integration\\Integrator.exe" /R /Extension:Excel'),
)

# Everyday commands that use the same binaries as the rules but are not what the rules look
# for. Each entry is (image, original file name, command line).
EVERYDAY_ADMIN_COMMANDS: tuple[tuple[str, str, str], ...] = (
    ("net.exe", "net.exe", "net use"),
    ("net.exe", "net.exe", "net view \\\\fs01.contoso.local"),
    ("net.exe", "net.exe", "net time \\\\dc01.contoso.local"),
    ("net.exe", "net.exe", "net localgroup administrators"),
    ("net.exe", "net.exe", "net user localsupport"),
    ("net.exe", "net.exe", "net accounts /domain"),
    ("ipconfig.exe", "ipconfig.exe", "ipconfig /all"),
    ("ipconfig.exe", "ipconfig.exe", "ipconfig /flushdns"),
    ("whoami.exe", "whoami.exe", "whoami /upn"),
    ("schtasks.exe", "schtasks.exe", "schtasks /query /fo list /v"),
    ("schtasks.exe", "schtasks.exe", 'schtasks /run /tn "\\Microsoft\\Windows\\Defrag\\ScheduledDefrag"'),
    ("reg.exe", "reg.exe", "reg query HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall /s"),
    ("reg.exe", "reg.exe", "reg export HKLM\\SOFTWARE\\Contoso C:\\Temp\\contoso.reg /y"),
    ("reg.exe", "reg.exe", "reg query HKLM\\SYSTEM\\CurrentControlSet\\Services\\Tcpip\\Parameters"),
    ("certutil.exe", "CertUtil.exe", "certutil -store my"),
    ("certutil.exe", "CertUtil.exe", "certutil -hashfile C:\\Temp\\setup.msi SHA256"),
    ("certutil.exe", "CertUtil.exe", "certutil -verify -urlfetch C:\\Temp\\server.cer"),
    ("wmic.exe", "wmic.exe", "wmic qfe list brief"),
    ("wmic.exe", "wmic.exe", "wmic os get caption,version,buildnumber"),
    ("wmic.exe", "wmic.exe", "wmic logicaldisk get name,size,freespace"),
    ("wevtutil.exe", "wevtutil.exe", "wevtutil qe System /c:20 /rd:true /f:text"),
    ("wevtutil.exe", "wevtutil.exe", "wevtutil gl Security"),
    ("gpresult.exe", "gprslt.exe", "gpresult /r"),
    ("powershell.exe", "PowerShell.EXE", "powershell.exe -ExecutionPolicy Bypass -File C:\\Scripts\\Get-DiskReport.ps1"),
    ("powershell.exe", "PowerShell.EXE", "powershell -ep bypass -Command Get-Service"),
    ("rundll32.exe", "RUNDLL32.EXE", "rundll32.exe shell32.dll,Control_RunDLL desk.cpl"),
)

# Harmless PowerShell the management agent runs as encoded commands.
RMM_CHECKS = (
    "Get-Service -Name Spooler | Select-Object -ExpandProperty Status",
    "Get-CimInstance Win32_LogicalDisk | Select-Object DeviceID, FreeSpace",
    "(Get-ItemProperty 'HKLM:\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion').ReleaseId",
    "Get-HotFix | Sort-Object InstalledOn | Select-Object -Last 1",
)

REGISTRY_BACKGROUND: tuple[tuple[str, str, str], ...] = (
    # (writer image, key, value data). {sid} is the user's SID.
    (f"{SYSTEM32}\\svchost.exe", "HKLM\\System\\CurrentControlSet\\Services\\W32Time\\Config\\LastKnownGoodTime", "QWORD (0x01d6ccc1-0x5a4c2a10)"),
    (f"{WINDOWS}\\explorer.exe", "HKU\\{sid}\\Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\UserAssist\\{{CEBFF5CD-ACE2-4F4F-9178-9926F41749EA}}\\Count\\HRZR_PGYFRFFVBA", "Binary Data"),
    (f"{WINDOWS}\\explorer.exe", "HKU\\{sid}\\Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\RecentDocs\\.docx\\0", "Binary Data"),
    (f"{SYSTEM32}\\svchost.exe", "HKLM\\System\\CurrentControlSet\\Services\\bam\\State\\UserSettings\\{sid}\\\\Device\\HarddiskVolume3\\Windows\\System32\\notepad.exe", "Binary Data"),
    (f"{MSMPENG_PLATFORM}\\MsMpEng.exe", "HKLM\\SOFTWARE\\Microsoft\\Windows Defender\\Signature Updates\\SignaturesLastUpdated", "Binary Data"),
    ("C:\\Program Files\\Microsoft Office\\root\\Office16\\WINWORD.EXE", "HKU\\{sid}\\Software\\Microsoft\\Office\\16.0\\Word\\Reading Locations\\Document 0\\File Path", "C:\\Users\\{user}\\Documents\\notes.docx"),
    (f"{SYSTEM32}\\svchost.exe", "HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\WindowsUpdate\\Orchestrator\\UScheduler\\LastScanTime", "QWORD (0x01d6ccc0-0x1f2e3d4c)"),
    ("C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe", "HKU\\{sid}\\Software\\Google\\Chrome\\BLBeacon\\state", "DWORD (0x00000001)"),
    (f"{SYSTEM32}\\svchost.exe", "HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Schedule\\TaskCache\\Tree\\Microsoft\\Windows\\UpdateOrchestrator\\Schedule Scan\\Index", "DWORD (0x00000003)"),
    (f"{SYSTEM32}\\WindowsPowerShell\\v1.0\\powershell.exe", "HKU\\{sid}\\Software\\Microsoft\\PowerShell\\1\\ShellIds\\Microsoft.PowerShell\\ExecutionPolicy", "RemoteSigned"),
)

RUN_KEY_PROGRAM_FILES: tuple[tuple[str, str, str], ...] = (
    # (writer image, Run value name, value data). Machine-wide installs in Program Files.
    ("C:\\Program Files\\Contoso\\VPN\\setup.exe", "ContosoVPN", '"C:\\Program Files\\Contoso\\VPN\\vpntray.exe" /minimized'),
    (f"{SYSTEM32}\\SecurityHealthSetup.exe", "SecurityHealth", "%windir%\\system32\\SecurityHealthSystray.exe"),
    ("C:\\Program Files\\Microsoft OneDrive\\OneDriveSetup.exe", "OneDrive", '"C:\\Program Files\\Microsoft OneDrive\\OneDrive.exe" /background'),
    ("C:\\Program Files\\Adobe\\Acrobat DC\\Acrobat\\AcroCEF\\AcroCEF.exe", "Adobe Acrobat Synchronizer", '"C:\\Program Files\\Adobe\\Acrobat DC\\Acrobat\\AdobeCollabSync.exe"'),
)

SECURITY_BACKGROUND_IDS = (4624, 4624, 4624, 4634, 4634, 4648, 4672, 4776, 4798, 5379, 4625)


def _poisson(rng: random.Random, mean: float) -> int:
    """Draw a Poisson count (Knuth's method), so rates below 1 still occur now and then."""
    limit = math.exp(-mean)
    count, product = 0, rng.random()
    while product > limit:
        count += 1
        product *= rng.random()
    return count


def _encoded(command: str) -> str:
    """Base64 of the UTF-16LE command, as PowerShell's -EncodedCommand expects."""
    return base64.b64encode(command.encode("utf-16-le")).decode("ascii")


def _call_trace(rng: random.Random, image: str) -> str:
    return (
        f"C:\\Windows\\SYSTEM32\\ntdll.dll+{rng.randrange(0x9c000, 0x9d000):x}"
        f"|C:\\Windows\\System32\\KERNELBASE.dll+{rng.randrange(0x20000, 0x80000):x}"
        f"|{image}+{rng.randrange(0x1000, 0x40000):x}"
    )


class _Writer:
    """Collects events for one host and adds the matching Security 4688 for each process."""

    def __init__(self, rng: random.Random, host: Host, events: list[BenignEvent]) -> None:
        self.rng = rng
        self.host = host
        self.events = events

    def process(
        self,
        behavior: str,
        child: Proc,
        parent: Proc,
        user: str | None = None,
        integrity: str = "Medium",
    ) -> None:
        account = user or self.host.account
        self.events.append(
            BenignEvent(
                "process_creation",
                behavior,
                {
                    "Image": child.image,
                    "OriginalFileName": child.original_file_name,
                    "CommandLine": child.command_line,
                    "ParentImage": parent.image,
                    "ParentCommandLine": parent.command_line,
                    "User": account,
                    "IntegrityLevel": integrity,
                },
            )
        )
        domain, _, name = account.partition("\\")
        self.security(behavior, 4688, name, domain)

    def net(self, behavior: str, command: str, parent: Proc, integrity: str = "Medium") -> None:
        """net.exe hands every command to net1.exe, so Sysmon records both processes."""
        net = Proc(f"{SYSTEM32}\\net.exe", "net.exe", command)
        arguments = command.split(" ", 1)[1]
        net1 = Proc(f"{SYSTEM32}\\net1.exe", "net1.exe", f"{SYSTEM32}\\net1 {arguments}")
        self.process(behavior, net, parent, integrity=integrity)
        self.process(behavior, net1, net, integrity=integrity)

    def access(self, behavior: str, source: str, target: str, granted: str) -> None:
        self.events.append(
            BenignEvent(
                "process_access",
                behavior,
                {
                    "SourceImage": source,
                    "TargetImage": target,
                    "GrantedAccess": granted,
                    "CallTrace": _call_trace(self.rng, source),
                },
            )
        )

    def registry(self, behavior: str, image: str, key: str, details: str) -> None:
        self.events.append(
            BenignEvent(
                "registry_set",
                behavior,
                {"EventType": "SetValue", "Image": image, "TargetObject": key, "Details": details},
            )
        )

    def security(
        self,
        behavior: str,
        event_id: int,
        user: str | None,
        domain: str | None,
        provider: str = SECURITY_PROVIDER,
    ) -> None:
        self.events.append(
            BenignEvent(
                "security",
                behavior,
                {
                    "EventID": event_id,
                    "Provider_Name": provider,
                    "Channel": "Security",
                    "SubjectUserName": user,
                    "SubjectDomainName": domain,
                },
            )
        )


def _cmd(command_line: str) -> Proc:
    return Proc(CMD_IMAGE, "Cmd.Exe", command_line)


def _logon(w: _Writer) -> None:
    """An interactive logon: Security events, the shell, the logon scripts and per-user apps."""
    host, rng = w.host, w.rng
    w.security("interactive_logon", 4624, f"{host.name}$", DOMAIN)
    w.process("interactive_logon", USERINIT, WINLOGON)
    w.process("interactive_logon", EXPLORER, USERINIT)
    finance = "finance" in host.roles
    script = FINANCE_LOGON_SCRIPT if finance else LOGON_SCRIPT
    script_cmd = _cmd(f'{CMD_IMAGE} /c ""{script}" "')
    w.process("logon_script", script_cmd, USERINIT)
    if finance:
        # for /f "tokens=*" %%g in ('whoami /groups') runs whoami through a child cmd.exe.
        inner = _cmd(f"{CMD_IMAGE} /c whoami /groups")
        w.process("logon_script_whoami_for_loop", inner, script_cmd)
        w.process("logon_script_whoami_for_loop", Proc(f"{SYSTEM32}\\whoami.exe", "whoami.exe", "whoami /groups"), inner)
    else:
        # whoami /groups /fo csv /nh > "%TEMP%\groups.csv", then findstr on the file.
        whoami = Proc(f"{SYSTEM32}\\whoami.exe", "whoami.exe", "whoami /groups /fo csv /nh")
        w.process("logon_script_whoami", whoami, script_cmd)
        findstr = Proc(f"{SYSTEM32}\\findstr.exe", "findstr.exe", f'findstr /i /c:"{DOMAIN}\\Sales" "{host.profile}\\AppData\\Local\\Temp\\groups.csv"')
        w.process("logon_script", findstr, script_cmd)
    w.net("logon_script", f"net use H: \\\\{FILE_SERVER}\\home$\\{host.user} /persistent:no", script_cmd)
    if "printers" in host.roles:
        gpo_cmd = _cmd(f'{CMD_IMAGE} /c ""{GPO_LOGON_SCRIPT}" "')
        gpscript = Proc(f"{SYSTEM32}\\gpscript.exe", "GPSCRIPT.EXE", "gpscript.exe /Logon")
        w.process("logon_script", gpscript, Proc(f"{SYSTEM32}\\svchost.exe", "svchost.exe", f"{SYSTEM32}\\svchost.exe -k netsvcs -p -s gpsvc"), integrity="System", user=SYSTEM_USER)
        w.process("logon_script", gpo_cmd, gpscript)
        w.process("gpo_logon_script_whoami", Proc(f"{SYSTEM32}\\whoami.exe", "whoami.exe", "whoami /groups"), gpo_cmd)
        w.process("logon_script", Proc(f"{SYSTEM32}\\cscript.exe", "cscript.exe", f'cscript //nologo "{GPO_SCRIPTS_DIR}\\addprinter.vbs"'), gpo_cmd)
    for _, path, arguments in host.apps:
        image = f"{host.profile}\\{path}"
        w.process("per_user_app_autostart", Proc(image, image.rsplit("\\", 1)[1], f'"{image}" {arguments}'), EXPLORER)
    if host.user.startswith("adm-") or "it" in host.roles:
        w.security("interactive_logon", 4672, host.user, DOMAIN)
    if rng.random() < 0.9:
        w.security("interactive_logon", 4634, None, None)


def _user_app_launch(w: _Writer) -> None:
    app = w.rng.choice(USER_APPS)
    launched = Proc(app.image, app.original_file_name, app.command_line.format(profile=w.host.profile))
    w.process("user_app_launch", launched, EXPLORER)
    if app.original_file_name in ("chrome.exe", "msedge.exe"):
        for _ in range(w.rng.randint(1, 3)):
            kind = w.rng.choice(BROWSER_CHILD_TYPES)
            child = Proc(app.image, app.original_file_name, f'"{app.image}" --type={kind} --lang=en-US')
            w.process("user_app_launch", child, launched)


def _system_background(w: _Writer) -> None:
    child, parent = w.rng.choice(SYSTEM_BACKGROUND)
    w.process("system_background", child, parent, user=SYSTEM_USER, integrity="System")


def _everyday_admin_command(w: _Writer) -> None:
    image_name, original, command = w.rng.choice(EVERYDAY_ADMIN_COMMANDS)
    parent = _cmd(f'"{CMD_IMAGE}" ')
    integrity = "High" if w.host.kind == "server" else "Medium"
    if image_name == "net.exe":
        w.net("everyday_admin_command", command, parent, integrity=integrity)
        return
    folder = f"{SYSTEM32}\\WindowsPowerShell\\v1.0" if image_name == "powershell.exe" else SYSTEM32
    if image_name == "wmic.exe":
        folder = f"{SYSTEM32}\\wbem"
    w.process("everyday_admin_command", Proc(f"{folder}\\{image_name}", original, command), parent, integrity=integrity)


def _updater_check(w: _Writer) -> None:
    w.process("updater_check", w.rng.choice(UPDATERS), SVCHOST_SCHEDULE, user=SYSTEM_USER, integrity="System")


def _whoami_no_privilege_flag(w: _Writer) -> None:
    command = w.rng.choice(("whoami", "whoami /user", "whoami /fqdn"))
    w.process("whoami_no_privilege_flag", Proc(f"{SYSTEM32}\\whoami.exe", "whoami.exe", command), _cmd(f'"{CMD_IMAGE}" '))


def _office_open_with_dialog(w: _Writer) -> None:
    attachment = f"{w.host.profile}\\AppData\\Local\\Microsoft\\Windows\\INetCache\\Content.Outlook\\Q2W3E4R5\\scan_0412.xyz"
    dialog = Proc(f"{SYSTEM32}\\rundll32.exe", "RUNDLL32.EXE", f"{SYSTEM32}\\rundll32.exe {SYSTEM32}\\shell32.dll,OpenAs_RunDLL {attachment}")
    w.process("office_open_with_dialog", dialog, OUTLOOK)


def _helpdesk_domain_user_lookup(w: _Writer) -> None:
    """Help desk staff look up a colleague's domain account (lockout, password expiry)."""
    first, last = w.rng.choice(FIRST_NAMES), w.rng.choice(LAST_NAMES)
    w.net("helpdesk_domain_user_lookup", f"net user {first}.{last} /domain", _cmd(f'"{CMD_IMAGE}" '))


def _admin_whoami_troubleshooting(w: _Writer) -> None:
    command = w.rng.choice(("whoami /all", "whoami /priv", "whoami /groups"))
    w.process("admin_whoami_troubleshooting", Proc(f"{SYSTEM32}\\whoami.exe", "whoami.exe", command), _cmd(f'"{CMD_IMAGE}" '), integrity="High")


def _admin_local_group_grant(w: _Writer) -> None:
    first, last = w.rng.choice(FIRST_NAMES), w.rng.choice(LAST_NAMES)
    command = f'net localgroup "Remote Desktop Users" {DOMAIN}\\{first}.{last} /add'
    w.net("admin_local_group_grant", command, _cmd(f'"{CMD_IMAGE}" '), integrity="High")


def _admin_certutil_crl_fetch(w: _Writer) -> None:
    command = "certutil -urlcache -split -f http://pki.contoso.local/crl/Contoso-Issuing-CA.crl C:\\Temp\\Contoso-Issuing-CA.crl"
    w.process("admin_certutil_crl_fetch", Proc(f"{SYSTEM32}\\certutil.exe", "CertUtil.exe", command), _cmd(f'"{CMD_IMAGE}" '), integrity="High")


def _certutil_installer_decode(w: _Writer) -> None:
    temp = f"{w.host.profile}\\AppData\\Local\\Temp\\ContosoReaderSetup"
    installer = Proc(f"{temp}\\setup.exe", "setup.exe", f'"{temp}\\setup.exe" /quiet')
    command = f'certutil -decode "{temp}\\payload.b64" "{temp}\\payload.cab"'
    w.process("certutil_installer_decode", Proc(f"{SYSTEM32}\\certutil.exe", "CertUtil.exe", command), installer)


def _excel_macro_shell(w: _Writer) -> None:
    command = f'cmd.exe /c copy /y "\\\\{FILE_SERVER}\\finance\\exports\\ledger.csv" "{w.host.profile}\\Documents\\ledger.csv"'
    w.process("excel_macro_shell", _cmd(command), Proc(EXCEL.image, EXCEL.original_file_name, EXCEL.command_line.format(profile=w.host.profile)))


def _intranet_hta_app(w: _Writer) -> None:
    command = w.rng.choice((
        '"C:\\Windows\\System32\\mshta.exe" "http://intranet.contoso.local/apps/timesheet.hta"',
        f'"C:\\Windows\\System32\\mshta.exe" "\\\\{FILE_SERVER}\\apps\\leave_request.hta"',
    ))
    w.process("intranet_hta_app", Proc(f"{SYSTEM32}\\mshta.exe", "MSHTA.EXE", command), EXPLORER)


def _schtasks_updater_per_user_task(w: _Writer) -> None:
    updater = f"{w.host.profile}\\AppData\\Local\\ContosoNotes\\Update.exe"
    command = f'schtasks /create /f /sc daily /st 10:00 /tn "ContosoNotes Update {w.host.sid}" /tr "\\"{updater}\\" --check"'
    installer = Proc(updater, "Update.exe", f'"{updater}" --install')
    w.process("schtasks_updater_per_user_task", Proc(f"{SYSTEM32}\\schtasks.exe", "schtasks.exe", command), installer)


def _admin_maintenance_task(w: _Writer) -> None:
    command = 'schtasks /create /f /ru SYSTEM /sc weekly /d SUN /st 02:00 /tn "Contoso\\CleanupTemp" /tr "powershell.exe -NoProfile -File C:\\Scripts\\Clear-TempFiles.ps1"'
    w.process("admin_maintenance_task", Proc(f"{SYSTEM32}\\schtasks.exe", "schtasks.exe", command), _cmd(f'"{CMD_IMAGE}" '), integrity="High")


def _rmm_agent_encoded_powershell(w: _Writer) -> None:
    check = w.rng.choice(RMM_CHECKS)
    command = f"powershell.exe -NoLogo -NoProfile -NonInteractive -EncodedCommand {_encoded(check)}"
    w.process("rmm_agent_encoded_powershell", Proc(POWERSHELL_IMAGE, "PowerShell.EXE", command), RMM_AGENT, user=SYSTEM_USER, integrity="System")


def _nightly_backup_reg_save(w: _Writer) -> None:
    """The backup agent saves the SYSTEM and SOFTWARE hives for system-state backups."""
    script = _cmd(f'{CMD_IMAGE} /c "{BACKUP_AGENT_DIR}\\scripts\\systemstate.cmd"')
    w.process("nightly_backup_reg_save", script, BACKUP_AGENT, user=SYSTEM_USER, integrity="System")
    for hive in ("SYSTEM", "SOFTWARE"):
        command = f'reg save HKLM\\{hive} "D:\\Backup\\SystemState\\{hive}.hiv" /y'
        w.process("nightly_backup_reg_save", Proc(f"{SYSTEM32}\\reg.exe", "reg.exe", command), script, user=SYSTEM_USER, integrity="System")


def _nightly_log_export(w: _Writer) -> None:
    script = _cmd(f"{CMD_IMAGE} /c C:\\Scripts\\export_logs.cmd")
    w.process("nightly_log_export", script, SVCHOST_SCHEDULE, user=SYSTEM_USER, integrity="System")
    command = f"wevtutil epl Security D:\\Logs\\{w.host.name}-Security.evtx /ow:true"
    w.process("nightly_log_export", Proc(f"{SYSTEM32}\\wevtutil.exe", "wevtutil.exe", command), script, user=SYSTEM_USER, integrity="System")


def _legacy_wmic_admin_script(w: _Writer) -> None:
    command = 'wmic process call create "cmd.exe /c C:\\Scripts\\rotate_logs.cmd"'
    parent = _cmd(f"{CMD_IMAGE} /c C:\\Scripts\\nightly.cmd")
    w.process("legacy_wmic_admin_script", Proc(f"{SYSTEM32}\\wbem\\WMIC.exe", "wmic.exe", command), parent, user=SYSTEM_USER, integrity="System")


def _provisioning_local_account(w: _Writer) -> None:
    name = f"svc_{w.rng.choice(('report', 'print', 'scan', 'sql'))}{w.rng.randint(1, 9)}"
    parent = Proc(POWERSHELL_IMAGE, "PowerShell.EXE", "powershell.exe -NoProfile -File C:\\Scripts\\New-ServiceAccount.ps1")
    w.net("provisioning_local_account", f"net user {name} /add /random", parent, integrity="High")


def _reimage_log_clear(w: _Writer) -> None:
    """The image preparation script clears the event logs on a freshly imaged workstation."""
    script = _cmd(f"{CMD_IMAGE} /c C:\\Windows\\Setup\\Scripts\\SetupComplete.cmd")
    w.process("reimage_log_clear", script, Proc(f"{SYSTEM32}\\oobe\\Setup.exe", "Setup.exe", "C:\\Windows\\System32\\oobe\\setup.exe"), user=SYSTEM_USER, integrity="System")
    for log in ("Application", "System", "Security"):
        w.process("reimage_log_clear", Proc(f"{SYSTEM32}\\wevtutil.exe", "wevtutil.exe", f"wevtutil cl {log}"), script, user=SYSTEM_USER, integrity="System")
    w.security("reimage_log_clear", 1102, f"{w.host.name}$", DOMAIN, provider=EVENTLOG_PROVIDER)


def _process_access_background(w: _Writer) -> None:
    source, target, granted = w.rng.choice((
        ("C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe", "C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe", "0x1478"),
        (f"{SYSTEM32}\\csrss.exe", f"{SYSTEM32}\\RuntimeBroker.exe", "0x1fffff"),
        (f"{WINDOWS}\\explorer.exe", f"{SYSTEM32}\\taskhostw.exe", "0x1000"),
        (f"{SYSTEM32}\\svchost.exe", f"{SYSTEM32}\\svchost.exe", "0x1400"),
        (f"{MSMPENG_PLATFORM}\\MsMpEng.exe", "C:\\Program Files\\Microsoft Office\\root\\Office16\\OUTLOOK.EXE", "0x101000"),
        (f"{SYSTEM32}\\Taskmgr.exe", f"{WINDOWS}\\explorer.exe", "0x1410"),
        (INVENTORY_AGENT, f"{WINDOWS}\\explorer.exe", "0x1410"),
    ))
    w.access("process_access_background", source, target, granted)


def _lsass_access_without_vm_read(w: _Writer) -> None:
    source, granted = w.rng.choice((
        (f"{SYSTEM32}\\Taskmgr.exe", "0x1000"),
        (RMM_AGENT.image, "0x1000"),
        ("C:\\Program Files (x86)\\Microsoft\\EdgeUpdate\\MicrosoftEdgeUpdate.exe", "0x1000"),
        (f"{SYSTEM32}\\SearchIndexer.exe", "0x1400"),
    ))
    w.access("lsass_access_without_vm_read", source, LSASS, granted)


def _lsass_access_filtered_os_or_defender(w: _Writer) -> None:
    source, granted = w.rng.choice((
        (f"{SYSTEM32}\\svchost.exe", "0x1000"),
        (f"{SYSTEM32}\\svchost.exe", "0x1410"),
        (f"{SYSTEM32}\\csrss.exe", "0x1fffff"),
        (f"{SYSTEM32}\\wininit.exe", "0x1000"),
        (f"{SYSTEM32}\\services.exe", "0x1000"),
        (f"{SYSTEM32}\\wbem\\WmiPrvSE.exe", "0x1410"),
        (f"{MSMPENG_PLATFORM}\\MsMpEng.exe", "0x1fffff"),
        ("C:\\Program Files\\Windows Defender Advanced Threat Protection\\MsSense.exe", "0x1410"),
    ))
    w.access("lsass_access_filtered_os_or_defender", source, LSASS, granted)


def _inventory_agent_lsass_scan(w: _Writer) -> None:
    """The daily software inventory lists every process's modules, which needs VM_READ."""
    w.access("inventory_agent_lsass_scan", INVENTORY_AGENT, LSASS, "0x1410")


def _backup_agent_lsass_access(w: _Writer) -> None:
    w.access("backup_agent_lsass_access", BACKUP_AGENT.image, LSASS, "0x1fffff")


def _registry_background(w: _Writer) -> None:
    image, key, details = w.rng.choice(REGISTRY_BACKGROUND)
    w.registry("registry_background", image, key.format(sid=w.host.sid), details.format(user=w.host.user))


def _run_key_program_files_app(w: _Writer) -> None:
    image, name, details = w.rng.choice(RUN_KEY_PROGRAM_FILES)
    w.registry("run_key_program_files_app", image, f"HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run\\{name}", details)


def _run_key_per_user_app(w: _Writer) -> None:
    value_name, path, arguments = w.rng.choice(w.host.apps)
    image = f"{w.host.profile}\\{path}"
    key = f"HKU\\{w.host.sid}\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\{value_name}"
    w.registry("run_key_per_user_app", image, key, f'"{image}" {arguments}')


def _run_key_programdata_agent(w: _Writer) -> None:
    image = "C:\\ProgramData\\Contoso\\PrintAgent\\PrintAgent.exe"
    w.registry("run_key_programdata_agent", image, "HKLM\\SOFTWARE\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Run\\ContosoPrintAgent", f'"{image}" /tray')


def _security_background(w: _Writer) -> None:
    event_id = w.rng.choice(SECURITY_BACKGROUND_IDS)
    if event_id in (4624, 4634, 4776, 5379):
        w.security("security_background", event_id, f"{w.host.name}$", DOMAIN)
    elif event_id == 4625:
        w.security("security_background", event_id, "-", "-")
    else:
        w.security("security_background", event_id, w.host.user, DOMAIN)


EMITTERS = {
    "user_app_launch": _user_app_launch,
    "system_background": _system_background,
    "everyday_admin_command": _everyday_admin_command,
    "updater_check": _updater_check,
    "whoami_no_privilege_flag": _whoami_no_privilege_flag,
    "office_open_with_dialog": _office_open_with_dialog,
    "helpdesk_domain_user_lookup": _helpdesk_domain_user_lookup,
    "admin_whoami_troubleshooting": _admin_whoami_troubleshooting,
    "admin_local_group_grant": _admin_local_group_grant,
    "admin_certutil_crl_fetch": _admin_certutil_crl_fetch,
    "certutil_installer_decode": _certutil_installer_decode,
    "excel_macro_shell": _excel_macro_shell,
    "intranet_hta_app": _intranet_hta_app,
    "schtasks_updater_per_user_task": _schtasks_updater_per_user_task,
    "admin_maintenance_task": _admin_maintenance_task,
    "rmm_agent_encoded_powershell": _rmm_agent_encoded_powershell,
    "nightly_backup_reg_save": _nightly_backup_reg_save,
    "nightly_log_export": _nightly_log_export,
    "legacy_wmic_admin_script": _legacy_wmic_admin_script,
    "provisioning_local_account": _provisioning_local_account,
    "process_access_background": _process_access_background,
    "lsass_access_without_vm_read": _lsass_access_without_vm_read,
    "lsass_access_filtered_os_or_defender": _lsass_access_filtered_os_or_defender,
    "inventory_agent_lsass_scan": _inventory_agent_lsass_scan,
    "backup_agent_lsass_access": _backup_agent_lsass_access,
    "registry_background": _registry_background,
    "run_key_program_files_app": _run_key_program_files_app,
    "run_key_per_user_app": _run_key_per_user_app,
    "run_key_programdata_agent": _run_key_programdata_agent,
    "security_background": _security_background,
}


def build_hosts(fleet: Fleet, rng: random.Random) -> list[Host]:
    """Name the hosts and assign users and roles. The first workstations belong to IT staff,
    the next ones to finance, and every third workstation gets the printer logon script."""
    names = [f"{first}.{last}" for first in FIRST_NAMES for last in LAST_NAMES]
    users = rng.sample(names, k=fleet.workstations)
    timesheet = set(rng.sample(range(fleet.workstations), k=min(fleet.timesheet_users, fleet.workstations)))
    hosts = []
    for index, user in enumerate(users):
        roles = set()
        if index < fleet.it_workstations:
            roles.add("it")
        elif index < fleet.it_workstations + fleet.finance_workstations:
            roles.add("finance")
        if index % 3 == 2:
            roles.add("printers")
        if index in timesheet:
            roles.add("timesheet")
        apps = tuple(rng.sample(PER_USER_APPS, k=rng.randint(2, 3)))
        hosts.append(Host(f"WS{index + 1:02d}", "workstation", user, 1100 + index, frozenset(roles), apps))
    for index in range(fleet.servers):
        hosts.append(Host(f"SRV{index + 1:02d}", "server", "adm-ops", 1050))
    return hosts


def _rates(host: Host) -> list[tuple[str, float]]:
    if host.kind == "server":
        return list(SERVER_RATES.items())
    rates = list(WORKSTATION_RATES.items())
    if "it" in host.roles:
        rates += IT_WORKSTATION_RATES.items()
    if "finance" in host.roles:
        rates += FINANCE_WORKSTATION_RATES.items()
    if "timesheet" in host.roles:
        rates += TIMESHEET_USER_RATES.items()
    return rates


def iter_events(seed: int = DEFAULT_SEED, fleet: Fleet = Fleet()) -> Iterator[BenignEvent]:
    """Yield the events of the simulated period in a fixed order: day by day, host by host."""
    rng = random.Random(seed)
    hosts = build_hosts(fleet, rng)
    workstations = [host for host in hosts if host.kind == "workstation"]
    reimaged = {
        (rng.randrange(fleet.days), rng.choice(workstations).name)
        for _ in range(REIMAGED_HOSTS if workstations and fleet.days else 0)
    }
    for day in range(fleet.days):
        for host in hosts:
            events: list[BenignEvent] = []
            writer = _Writer(rng, host, events)
            if (day, host.name) in reimaged:
                _reimage_log_clear(writer)
            if host.kind == "workstation":
                for _ in range(rng.randint(*LOGONS_PER_DAY)):
                    _logon(writer)
            for behavior, rate in _rates(host):
                for _ in range(_poisson(rng, rate)):
                    EMITTERS[behavior](writer)
            yield from events


def generate(seed: int = DEFAULT_SEED, fleet: Fleet = Fleet()) -> list[BenignEvent]:
    """Return all events of the simulated period. See ``iter_events``."""
    return list(iter_events(seed, fleet))


def digest(events: list[BenignEvent]) -> str:
    """SHA-256 of the events in canonical JSON, to check that two runs produced the same data."""
    hasher = hashlib.sha256()
    for event in events:
        record = {"logsource": event.logsource, "behavior": event.behavior, "fields": event.fields}
        hasher.update(json.dumps(record, sort_keys=True, separators=(",", ":")).encode("utf-8"))
        hasher.update(b"\n")
    return hasher.hexdigest()


def write_events(events: list[BenignEvent], directory: Path) -> dict[str, Path]:
    """Write one ``<logsource>.jsonl`` file per log source into ``directory``, replacing old ones.

    Each line holds ``EVENT_ID_COLUMN`` (the event's position within its log source),
    ``BEHAVIOR_COLUMN`` and the event's fields. Fields not in the log source's schema raise
    ValueError, like ``dac.events.load_events``.
    """
    directory.mkdir(parents=True, exist_ok=True)
    paths = {logsource: directory / f"{logsource}.jsonl" for logsource in SCHEMAS}
    counters = dict.fromkeys(SCHEMAS, 0)
    handles = {logsource: path.open("w", encoding="utf-8") for logsource, path in paths.items()}
    try:
        for event in events:
            unknown = set(event.fields) - set(SCHEMAS[event.logsource])
            if unknown:
                raise ValueError(f"{event.behavior} event has fields not in the {event.logsource} schema: {sorted(unknown)}")
            index = counters[event.logsource]
            counters[event.logsource] += 1
            record = {EVENT_ID_COLUMN: index, BEHAVIOR_COLUMN: event.behavior, **event.fields}
            handles[event.logsource].write(json.dumps(record, sort_keys=True) + "\n")
    finally:
        for handle in handles.values():
            handle.close()
    return paths


def load_written_events(connection: duckdb.DuckDBPyConnection, paths: dict[str, Path]) -> None:
    """Load files from ``write_events`` into one table per log source, named after it.

    The column types come from ``dac.events.SCHEMAS``, so a table has the same columns as
    one made by ``dac.events.load_events`` plus ``BEHAVIOR_COLUMN``. Bulk loading from JSON
    is used because row-by-row inserts take seconds for this many events.
    """
    for logsource, path in paths.items():
        columns = {EVENT_ID_COLUMN: "INTEGER", BEHAVIOR_COLUMN: "VARCHAR", **SCHEMAS[logsource]}
        connection.execute(
            f"CREATE TABLE {logsource} AS SELECT * FROM "
            "read_json($path, format='newline_delimited', columns=$columns)",
            {"path": str(path), "columns": columns},
        )

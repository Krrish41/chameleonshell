"""
MITRE ATT&CK Enterprise v16 knowledge base for Linux, container and cloud hosts.

TECHNIQUES lists, for every technique, its reporting tactic and the signatures that reveal it in
a shell command. A signature is a regular expression. The form "@name|name::rest" matches a
program in command position (start of the line, after ; | & or sudo, inside $( ) ...), followed by
the expression "rest" on the same line.

Weights follow the tactic. A few techniques that administrators use every day carry their own,
lower weight. Two techniques of later ATT&CK versions are reported under their v16 parent.
"""
import re
from functools import lru_cache
from typing import Any, Dict, List, Pattern, Tuple

ATTACK_VERSION = "16"

MITRE_TACTICS: Dict[str, Dict[str, Any]] = {
    "TA0043": {"name": "Reconnaissance", "weight": 5.0, "color": "#8E96A4"},
    "TA0001": {"name": "Initial Access", "weight": 15.0, "color": "#00E5FF"},
    "TA0002": {"name": "Execution", "weight": 20.0, "color": "#00F59B"},
    "TA0003": {"name": "Persistence", "weight": 25.0, "color": "#FFB800"},
    "TA0004": {"name": "Privilege Escalation", "weight": 35.0, "color": "#FF9100"},
    "TA0005": {"name": "Defense Evasion", "weight": 30.0, "color": "#FF5252"},
    "TA0006": {"name": "Credential Access", "weight": 40.0, "color": "#FF1744"},
    "TA0007": {"name": "Discovery", "weight": 10.0, "color": "#7C4DFF"},
    "TA0008": {"name": "Lateral Movement", "weight": 35.0, "color": "#E040FB"},
    "TA0009": {"name": "Collection", "weight": 20.0, "color": "#FF6E40"},
    "TA0011": {"name": "Command and Control", "weight": 25.0, "color": "#40C4FF"},
    "TA0010": {"name": "Exfiltration", "weight": 45.0, "color": "#FF2A54"},
    "TA0040": {"name": "Impact", "weight": 50.0, "color": "#D50000"},
}

SECURITY_TOOLS = r"(?:falcon|crowdstrike|osquery\w*|wazuh\w*|ossec|clam\w*|cbagentd|cbdaemon|auditd|rsyslog|syslog-ng|fail2ban|mdatp|sentinel\w*|aliyun\w*|aegis|cloudmonitor|qualys\w*|falco|tripwire|aide|packetbeat|filebeat|auditbeat|icinga2?|bareos-fd|splunk\w*|apparmor|selinux)"
SECRET_FILES = (r"(?:\.aws/(?:credentials|config)|\.env\b|wp-config\.php|\.git-credentials|\.docker/config\.json|\.dockercfg|\.kube/config|kubeconfig|\.npmrc|\.pypirc|\.netrc|\.pgpass|\.?my\.cnf|\.mongorc|terraform\.(?:tfvars|tfstate)"
                r"|\.vault-token|msal_token_cache|\.azure/|\.config/gcloud|application_default_credentials|\.oci/|\.drone\.yml|\.boto\b|\.s3cfg|credentials?\.(?:json|xml|txt|db)|secrets?\.(?:ya?ml|json)|serviceaccount/(?:token|\s|$)|/etc/kubernetes/admin\.conf|database\.yml|\.travis\.yml|\.circleci|Jenkinsfile|settings\.xml)")
WRITE = r"(?:>>?|\btee\b|\bsed\b.{0,40}\s-i|\bcp\b|\bmv\b|\brm\b|\bln\b|\btruncate\b|\bshred\b|\bunlink\b|\bdd\b.{0,80}of=|\bed\b|\bee\b)"

# (id, name, reporting tactic, what it means, signatures[, own weight])
_TABLE: List[Tuple] = [
    # Reconnaissance
    ("T1595", "Active Scanning", "TA0043", "Scanning outside networks from this host.", ["@masscan|zmap|zgrab2?|nuclei|nikto|dirb|gobuster|ffuf|wpscan"]),
    ("T1592", "Gather Victim Host Information", "TA0043", "Looking up owners and names of addresses.", ["@whois|dig|nslookup|host::\\s+\\S"]),
    # Initial Access
    ("T1190", "Exploit Public-Facing Application", "TA0001", "Exploiting a web application or an exposed service.", [r"\bwp-login\b", r"\bphpMyAdmin\b", r"\$\{jndi:", r"log4j|log4shell", r"(?:\.\./){3,}", r"@(?:sqlmap|msfconsole|msfvenom)"]),
    ("T1078.003", "Valid Accounts: Local Accounts", "TA0001", "Activating or using an existing local account.", ["@chsh::.{0,80}\\b(?:nobody|daemon|bin|www-data|games|sync)\\b", "@usermod::.{0,60}(?:--password|\\s-p\\b|--unlock|\\s-U\\b|\\s-e\\b)", "@passwd::\\s+(?:-u|--unlock|-d)\\b", "@su::.{0,40}\\b(?:nobody|daemon|www-data|art)\\b"]),
    ("T1195.002", "Supply Chain Compromise: Software Supply Chain", "TA0001", "Running a package whose install script carries a payload.", [r"\b(?:pre|post)install\b", "@npm|pip3?|gem::.{0,60}install.{0,120}(?:https?://|git\\+|--index-url|--registry)"]),
    # Execution
    ("T1059.004", "Command and Scripting Interpreter: Unix Shell", "TA0002", "Running shell code or a script.", [
        r"\|\s*(?:sudo\s+)?(?:\S*/)?(?:ba|z|k|da|a)?sh\b", "@(?:ba|z|k|da|a)?sh::\\s+-\\w*c\\b", "@(?:ba|z|k|da|a)?sh::\\s+(?!-)\\S+", "@(?:ba|z|k|da|a)?sh::\\s+-i\\b", "@(?:ba)?sh::\\s*(?:&|<)", r"\beval\s+\S", "@source|\\.::\\s+\\S+", r"/etc/shells", r"(?:^|[;&|]\s*)\./\S+", r"busybox\s+(?:a|ba)?sh\b",
        r"(?:^|[;&|]\s*)(?:sudo\s+|nohup\s+)?/(?:tmp|var/tmp|dev/shm)/\S+", r"\bLinEnum|linpeas|\blse\.sh", r"@script::\s.{0,40}-c", r"\bfor\s+\w+\s+in\b.{0,200};\s*do\b", r"@(?:emacs|vim?|less|man|awk|find|expect)::.{0,120}/bin/(?:ba)?sh"]),
    ("T1059.006", "Command and Scripting Interpreter: Python", "TA0002", "Running Python code.", [r"\bpython[\d.]*\s+(?:-\w\s+)*-c\b", r"\bpython[\d.]*\s+\S+\.py\b", r"\|\s*python[\d.]*\b", r"\$\{?\w*py\w*\}?\"?\s+-c\b", r"\bpty\.spawn\b"]),
    ("T1059", "Command and Scripting Interpreter", "TA0002", "Running code with another interpreter.", ["@perl::\\s+-\\w*[eE]", "@ruby::\\s+-e", "@php\\d?::\\s+-r", "@node|nodejs::\\s+(?:-e|--eval)", "@lua|tclsh|osascript|gdb::\\s.{0,40}-(?:e|ex)\\b"]),
    ("T1053.002", "Scheduled Task/Job: At", "TA0002", "Scheduling a job with at.", ["@at::\\s+(?:-[flmt]\\s*\\S*\\s*)*(?:now|noon|midnight|teatime|tomorrow|\\d)", "@batch|atrm|atq", r"/var/spool/(?:at|cron/atjobs)|/etc/at\.(?:allow|deny)"]),
    ("T1053.006", "Scheduled Task/Job: Systemd Timers", "TA0002", "Scheduling a job with a systemd timer.", [r"--on-(?:calendar|boot|active|unit-active|startup)", r"\bOnCalendar=|\bOnBootSec=|\bOnUnitActiveSec=|\[Timer\]", r"\S+\.timer\b"]),
    ("T1569", "System Services", "TA0002", "Running code through the service manager.", ["@systemd-run", "@systemctl::\\s+(?:--\\S+\\s+)*(?:start|restart|reload|daemon-reload|try-restart)\\b", "@service::\\s+\\S+\\s+(?:start|restart)\\b", "@initctl|rc-service::\\s"]),
    ("T1609", "Container Administration Command", "TA0002", "Running a command inside a container.", ["@docker|podman|crictl|nerdctl|kubectl|oc::\\s+(?:-\\S+\\s+\\S+\\s+)*exec\\b", r"/(?:exec|attach)\?.{0,60}command="]),
    ("T1610", "Deploy Container", "TA0002", "Starting a container that brings the attacker's tools.", ["@docker|podman|nerdctl::\\s+(?:container\\s+)?(?:run|create|load|import)\\b", "@docker::\\s+(?:build|compose\\s+up)\\b", "@kubectl|oc::\\s+(?:-\\S+\\s+\\S+\\s+)*(?:run|create|apply|replace)\\b", "@helm::\\s+(?:install|upgrade)", r"/containers/create"]),
    # Persistence
    ("T1053.003", "Scheduled Task/Job: Cron", "TA0003", "Planting a cron job.", ["@crontab::\\s+(?!-l|-V)\\S", "@crontab::\\s*(?:$|<)", r"/etc/cron\w*|/etc/anacrontab|/var/spool/cron|/etc/periodic", r"\*/\d+\s+\*\s+\*\s+\*|@reboot\b"]),
    ("T1098.004", "Account Manipulation: SSH Authorized Keys", "TA0003", "Adding a key that opens the account.", [r"authorized_keys", "@ssh-copy-id", r"AuthorizedKeysFile|AuthorizedKeysCommand"]),
    ("T1098", "Account Manipulation", "TA0003", "Changing passwords or adding groups to an account.", ["@chpasswd", "@usermod::.{0,60}(?:-a?G|--groups|-g|--gid)\\b", "@gpasswd::\\s+-[aAM]", "@passwd::\\s+(?!-)\\w+", "@adduser::\\s+\\w+\\s+(?:sudo|wheel|root|docker|admin)\\b", r"\|\s*(?:sudo\s+)?passwd\b", r"@aws::.{0,20}iam\s+(?:attach|put|add)-\S+"]),
    ("T1136.001", "Create Account: Local Account", "TA0003", "Creating a local user.", ["@useradd|newusers", "@adduser::\\s+(?!\\w+\\s+(?:sudo|wheel|root|docker|admin)\\b)\\S", r">>\s*/etc/passwd", "@pw::\\s+useradd"]),
    ("T1136.002", "Create Account: Domain Account", "TA0003", "Creating a directory user.", ["@ldapadd|ldapmodify", "@samba-tool::\\s+user\\s+(?:create|add)", "@net::\\s+(?:ads|rpc)\\s+user\\s+add"]),
    ("T1136.003", "Create Account: Cloud Account", "TA0003", "Creating a cloud user or key.", [r"@aws::.{0,20}iam\s+create-(?:user|access-key|login-profile|role)", "@az::\\s+ad\\s+(?:user|sp)\\s+create", "@gcloud::\\s+iam\\s+service-accounts\\s+(?:keys\\s+)?create"]),
    ("T1543.002", "Create or Modify System Process: Systemd Service", "TA0003", "Installing a service that starts with the machine.", [r"/(?:etc|lib|usr/lib|run)/systemd/system/\S+\.service|\.config/systemd/user|/etc/init\.d/\S", r"\bExecStart=", "@systemctl::\\s+(?:--\\S+\\s+)*(?:enable|reenable|link|edit)\\b"]),
    ("T1037.004", "Boot or Logon Initialization Scripts: RC Scripts", "TA0003", "Changing a start script of the system.", [r"/etc/rc\.local|/etc/rc\.common|/etc/rc\d?\.d/|\brc\.conf\b", "@update-rc\\.d|chkconfig::.{0,60}(?:defaults|enable|on|add)\\b"]),
    ("T1546.004", "Event Triggered Execution: Unix Shell Configuration Modification", "TA0003", "Changing files that every new shell runs.", [WRITE + r".{0,200}(?:\.bashrc|\.bash_profile|\.bash_login|\.bash_logout|\.profile\b|\.zshrc|\.zprofile|\.cshrc|\.kshrc|\.shrc|/etc/profile|/etc/bash\.bashrc|/etc/zsh|/etc/environment|/etc/skel/)"]),
    ("T1546.005", "Event Triggered Execution: Trap", "TA0003", "Running code on a shell signal.", [r"\btrap\s+(?:--\s+)?['\"]?\S+.{0,200}\b(?:EXIT|DEBUG|ERR|RETURN|SIG\w+|INT|TERM|HUP|[0-9]{1,2})\b"]),
    ("T1546", "Event Triggered Execution", "TA0003", "Running code when another program starts.", [r"\b(?:site|user)customize\.py|getusersitepackages|(?:site|dist)-packages/\S*\.pth", r"/etc/update-motd\.d/|/etc/udev/rules\.d/|/etc/apt/apt\.conf\.d/|/etc/NetworkManager/dispatcher\.d", r"\.git/hooks/|core\.(?:sshCommand|hooksPath|pager)"]),
    ("T1546.016", "Event Triggered Execution: Installer Packages", "TA0003", "Building a package whose install script runs code.", [r"\bDEBIAN/(?:pre|post)(?:inst|rm)\b|\b(?:postinst|preinst)\b|%post\b", "@dpkg-deb|rpmbuild|fpm"]),
    ("T1547.006", "Boot or Logon Autostart Execution: Kernel Modules and Extensions", "TA0003", "Loading a kernel module.", ["@insmod|depmod|kmod|kldload", "@modprobe::\\s+(?!-r)", r"/etc/modules(?:-load\.d)?\b"]),
    ("T1547.013", "Boot or Logon Autostart Execution: XDG Autostart Entries", "TA0003", "Starting with the desktop session.", [r"\.config/autostart|/etc/xdg/autostart"]),
    ("T1574.006", "Hijack Execution Flow: Dynamic Linker Hijacking", "TA0003", "Forcing a library into every program.", [r"ld\.so\.preload", r"\bLD_(?:PRELOAD|LIBRARY_PATH|AUDIT)\s*=", r"/etc/ld\.so\.conf"]),
    ("T1505.003", "Server Software Component: Web Shell", "TA0003", "Placing a script on the web server that runs commands.", [r"<\?(?:php|=).{0,200}(?:system|exec|passthru|shell_exec|eval|popen|assert|\$_(?:GET|POST|REQUEST))", r"(?:>|\s-[oO]|\bcp\b|\bmv\b|\btee\b).{0,120}/var/www/\S*\.(?:php\d?|jspx?|aspx?|phtml|cgi)"]),
    ("T1556.003", "Modify Authentication Process: Pluggable Authentication Modules", "TA0003", "Changing how logins are checked.", [WRITE + r".{0,160}/etc/pam\.(?:d/|conf)", r"/pam_\w+\.so\b", r"/lib/\S*security/pam_"]),
    ("T1554", "Compromise Host Software Binary", "TA0003", "Replacing a system program.", [r"@(?:cp|mv|install|ln)::\s+(?:-\S+\s+)*\S+\s+(?:/usr)?(?:/local)?/s?bin/(?:ssh|sshd|ls|ps|netstat|ss|su|sudo|login|bash|sh|cat|find|top|passwd|curl|wget)\b"]),
    # Privilege Escalation
    ("T1548.001", "Abuse Elevation Control Mechanism: Setuid and Setgid", "TA0004", "Making or searching for programs that run as root.", ["@chmod::\\s+(?:-\\S+\\s+)*(?:[ugoa]*[+=][rwxXt]*s[rwxXt]*|0?[2467][0-7]{3})\\b", r"-perm\s+[-/]?(?:0?[246]000|[ug]+[=+]s)", "@setcap|getcap", r"\bcap_set(?:uid|gid)\b|cap_sys_admin|cap_dac"]),
    ("T1548.003", "Abuse Elevation Control Mechanism: Sudo and Sudo Caching", "TA0004", "Using or widening sudo rights.", [r"\bsudo\s+(?:-\w\s+)*(?:-[lisSkv]\b|--list|--shell|--login|su\b|bash\b|sh\b|visudo\b|ee\b)", r"/etc/sudoers|/etc/sudoers\.d|/usr/local/etc/sudoers", r"\bNOPASSWD\b|timestamp_timeout|tty_tickets", "@visudo"]),
    ("T1068", "Exploitation for Privilege Escalation", "TA0004", "Using a kernel or program flaw to become root.", [r"dirty.?(?:pipe|cow|cred|frag)", r"pwnkit|baron.?samedit|sudoedit\s+-s|looney.?tunables|polkit.{0,20}exploit", r"\bCVE-\d{4}-\d{3,}", r"(?:^|[\s/])(?:exploit|privesc|rootme|getroot)(?:\.(?:c|py|sh))?\b", r"linux-exploit-suggester|\bles\.sh"]),
    ("T1611", "Escape to Host", "TA0004", "Leaving a container.", [r"\bnsenter\b", r"(?:docker|podman|nerdctl).{0,200}(?:--privileged|-v\s*/:|--volume[ =]/:|--mount\s+\S*source=/,|--pid[= ]host|--cap-add)", r"docker\.sock", r"\brelease_agent\b|notify_on_release|\bcore_pattern\b", r"\bhostPath\b|hostPID", "@chroot::\\s+/(?:mnt|host|rootfs)", "@mount::\\s+.{0,40}/dev/(?:sd|nvme|xvd|vd)\\w+", "@runc|unshare::\\s.{0,40}-\\w*[rUm]"]),
    ("T1055.008", "Process Injection: Ptrace System Calls", "TA0004", "Writing into a running program with ptrace.", [r"ptrace_scope", r"\bPTRACE_\w+"]),
    ("T1055.009", "Process Injection: Proc Memory", "TA0004", "Writing into a running program through /proc.", [r"/proc/[^/\s]+/mem\b(?=.{0,40}(?:conv=notrunc|seek|of=))|of=/proc/[^/\s]+/mem\b", r"got_injection|instruction_overwrite|return_address_overwrite|process_inject"]),
    # Defense Evasion
    ("T1070.002", "Indicator Removal: Clear Linux or Mac System Logs", "TA0005", "Emptying or deleting system logs.", [WRITE + r"[^|;&]{0,160}/var/(?:log|audit|run/utmp|adm)\b(?!\S*/dpkg)", r"\bjournalctl\b.{0,60}--(?:vacuum|rotate|flush)", "@dmesg::\\s+(?:-c|-C|--clear)", WRITE + r"[^|;&]{0,60}/var/(?:spool/)?mail/root", "@utmpdump::.{0,80}-r", "@logrotate::\\s+(?:-f|--force)"]),
    ("T1070.003", "Indicator Removal: Clear Command History", "TA0005", "Deleting the shell history.", [r"\bhistory\s+-(?:c|cw|wc|d)\b", WRITE + r"[^|;&]{0,120}(?:\.\w*sh_history|\.history\b|\$\{?HISTFILE|_history\b)", r"/containers/\S*-json\.log|\bcontainer\s+prune\b", r"\bssh\b.{0,80}\s-T\b", r"\bHISTFILESIZE=0|\bHISTSIZE=0|\bunset\s+HISTFILE"]),
    ("T1562.003", "Impair Defenses: Impair Command History Logging", "TA0005", "Stopping the shell from keeping a history.", [r"\bHIST(?:FILE|SIZE|FILESIZE|CONTROL|IGNORE)=", r"\bunset\s+HIST\w+", r"\bset\s+(?:\+o\s+history|\+H)\b", r"\$\{?HISTFILE\b"]),
    ("T1070.004", "Indicator Removal: File Deletion", "TA0005", "Deleting tools and traces.", ["@rm|unlink::\\s+(?:-\\S+\\s+)*(?:['\"]?(?:/tmp/|/var/tmp/|/dev/shm/|/var/run/|\\.{0,2}/?\\.\\w)|\\$0|\\S*(?:loot|dump|payload|exploit)\\S*)", "@shred|srm|wipe"], 20.0),
    ("T1070.006", "Indicator Removal: Timestomp", "TA0005", "Changing file times to blend in.", ["@touch::\\s+(?:-\\w*[tramd]\\w*|--reference|--date)\\b", "@date::\\s+(?:-s|--set|\\d{8,12}|\"?\\$)", r"\bdebugfs\b.{0,120}(?:set_inode_field|[mca]time)"]),
    ("T1070.007", "Indicator Removal: Clear Network Connection History and Configurations", "TA0005", "Deleting the list of machines that were contacted.", [WRITE + r"[^|;&]{0,120}known_hosts", "@ssh-keygen::\\s+-R"]),
    ("T1070.008", "Indicator Removal: Clear Mailbox Data", "TA0005", "Deleting or copying mail.", [WRITE + r"[^|;&]{0,120}/var/(?:spool/)?mail\b", "@mail|mailx::.{0,60}(?:-H|delete|d\\s)"]),
    ("T1222.002", "File and Directory Permissions Modification: Linux and Mac", "TA0005", "Changing owners, modes or attributes.", ["@chmod|chown|chgrp|setfacl|chflags|chattr::\\s+\\S"], 10.0),
    ("T1564.001", "Hide Artifacts: Hidden Files and Directories", "TA0005", "Working in dot directories.", [r"(?:/tmp|/var/tmp|/dev/shm|/run|/var/run)/\.[\w.]", r"\bmkdir\s+(?:-\S+\s+)*(?:\S*/)?\.\w", r"@(?:mv|cp|touch)::\s+(?:-\S+\s+)*(?:\S+\s+)?(?:\S*/)?\.(?!ssh|bash|aws|env|config|profile)\w[\w-]*(?:\s|$)"], 20.0),
    ("T1027", "Obfuscated Files or Information", "TA0005", "Hiding a payload in encoded text.", [r"[A-Za-z0-9+/]{60,}={0,2}(?=['\"\s|]|$)", r"(?:\\x[0-9a-fA-F]{2}){4,}", r"\bbase64\b.{0,200}\|\s*(?:ba)?sh\b", r"\bcat\s+\S+\.dat\b.{0,40}\|", r"\\[0-7]{3}\\[0-7]{3}\\[0-7]{3}", r"\brev\b\s*\|\s*(?:ba)?sh"]),
    ("T1027.001", "Obfuscated Files or Information: Binary Padding", "TA0005", "Changing the hash of a file by adding bytes.", ["@truncate::.{0,40}-s\\s*\\+", r"\bdd\s+if=/dev/(?:zero|u?random)\b.{0,120}>>"]),
    ("T1027.002", "Obfuscated Files or Information: Software Packing", "TA0005", "Packing a program.", ["@upx"]),
    ("T1027.004", "Obfuscated Files or Information: Compile After Delivery", "TA0005", "Building the tool on the victim.", ["@gcc|g\\+\\+|cc|clang|tcc|rustc|javac|mcs|nasm::\\s+\\S", "@go::\\s+(?:run|build)", "@make::(?:\\s|$)"], 20.0),
    ("T1140", "Deobfuscate/Decode Files or Information", "TA0005", "Decoding a payload.", [r"\bbase64\b\s+(?:-\w*[dD]\b|--decode)", r"\bbase32\b\s+(?:-d|--decode)", r"\bb64decode\b|\bdecode_base64\b|\bbase64\.b\w+decode", r"\bxxd\b.{0,20}\s-r\b|\bxxd\s+-r", r"\bopenssl\b.{0,80}\s(?:enc|aes\S*|des\S*)\b.{0,80}\s-d\b", "@uudecode|gunzip|unxz|bunzip2"]),
    ("T1036.003", "Masquerading: Rename System Utilities", "TA0005", "Copying a system program under another name.", ["@cp|mv|ln::\\s+(?:-\\S+\\s+)*/(?:usr/)?s?bin/\\S+\\s+\\S+"]),
    ("T1036.004", "Masquerading: Masquerade Task or Service", "TA0005", "Giving a process the name of a system task.", [r"\bprctl\b|\bexec\s+-a\b|/proc/[^/\s]+/comm\b", r"grep.{0,20}\\\[\.\*\\\]", r"\bmount\s+(?:-o\s+bind|--bind).{0,60}/proc/"]),
    ("T1036.005", "Masquerading: Match Legitimate Name or Location", "TA0005", "Hiding behind the name of a system program.", [r"/(?:tmp|var/tmp|dev/shm)/\.?(?:sshd|crond?|kworker\S*|systemd\S*|dbus\S*|nginx|apache2|httpd|ksoftirqd|init)\b"]),
    ("T1036.006", "Masquerading: Space after Filename", "TA0005", "Hiding the file type behind a trailing space.", [r"@(?:mkdir|touch|cp|mv|chmod)::.{0,120}[\w.](?:\\ (?:\s|$)|\s['\"](?:\s|$))"]),
    ("T1036.008", "Masquerading: Masquerade File Type", "TA0005", "A script that pretends to be a picture or document.", [r"@(?:ba)?sh::\s+\S+\.(?:png|jpe?g|gif|pdf|txt|log|ico)\b", r"#!\s*/.{0,60}>\s*\S+\.(?:png|jpe?g|gif|pdf|ico)\b"]),
    ("T1014", "Rootkit", "TA0005", "Hiding processes or files from the system.", [r"diamorphine|\breptile\b|adore-ng|libprocesshider|processhider|\bjynx2?\b|\bazazel\b|bedevil|\bbdvl\b|suterusu|kovid", "@kill::\\s+-(?:31|61|62|63|64)\\b"]),
    ("T1562.001", "Impair Defenses: Disable or Modify Tools", "TA0005", "Stopping security software.", [r"\bsetenforce\s+(?:0|permissive)|SELINUX=(?:disabled|permissive)|selinux=0", r"\b(?:systemctl|service|rc-service|initctl)\b.{0,60}\b(?:stop|disable|mask|kill)\b.{0,60}" + SECURITY_TOOLS, r"\bservice\s+" + SECURITY_TOOLS + r"\s+stop", r"@(?:pkill|killall|kill)::.{0,80}" + SECURITY_TOOLS,
                                                                          r"\b(?:apt|apt-get|yum|dnf|rpm|dpkg|zypper)\b.{0,40}\b(?:remove|purge|erase|autoremove|-e|-r|--purge)\b.{0,80}" + SECURITY_TOOLS, r"randomize_va_space\s*=?\s*0|kernel/sysrq|kernel\.sysrq|\bkptr_restrict\b", r"real-time-protection|\bfalconctl\b|mdatp\s+config", WRITE + r".{0,160}(?:journald\.conf|rsyslog\.conf|/etc/rsyslog\.d|syslog-ng\.conf|/etc/syslog\.conf)", r"\baa-(?:teardown|disable|complain)\b|swapoff\s+-a"]),
    ("T1562.004", "Impair Defenses: Disable or Modify System Firewall", "TA0005", "Changing firewall rules.", ["@ip6?tables|iptables-legacy::\\s+(?:-t\\s+\\w+\\s+)?-(?:F|X|P|D|I|A|-flush|-delete|-policy|-insert|-append)\\b", "@ip6?tables-restore", "@ufw::\\s+(?:--force\\s+)?(?:disable|allow|reset|delete|logging|prepend|insert|default|reload)\\b", "@nft::\\s+(?:flush|delete|add|insert|-f)\\b", "@firewall-cmd", r"\b(?:systemctl|service)\b.{0,40}(?:stop|disable|mask).{0,30}(?:ufw|firewalld|iptables|nftables)", WRITE + r".{0,120}/etc/(?:default/ufw|ufw/|nftables|iptables|sysconfig/iptables)"]),
    ("T1562.006", "Impair Defenses: Indicator Blocking", "TA0005", "Keeping events from reaching the collector.", [WRITE + r".{0,120}/etc/hosts\b.{0,80}|0\.0\.0\.0\s+\S+\s*.{0,20}/etc/hosts", r"\bauditd\.conf\b", r"\bulimit\s+-c\s+0"], 20.0),
    ("T1562.008", "Impair Defenses: Disable or Modify Cloud Logs", "TA0005", "Switching cloud logging off.", [r"\bcloudtrail\b.{0,60}(?:stop-logging|delete-trail|put-event-selectors|update-trail|event-selectors|\bstop\b|\bdelete\b|lifecycle)", r"\b(?:delete|remove)-?flow-logs", r"\bguardduty\b.{0,60}(?:delete|update)-detector", r"\baws\b.{0,20}\blogs\s+delete-\S+", r"dns-delete-logs"]),
    ("T1562.012", "Impair Defenses: Disable or Modify Linux Audit System", "TA0005", "Switching the audit daemon off.", ["@auditctl::\\s+(?:-D|-e\\s*0|-b\\s*0|-W|-d)\\b", r"(?:stop|disable|kill\w*|mask)\s.{0,20}\bauditd\b|\bauditd\s+stop\b", WRITE + r".{0,120}/etc/audit/"]),
    ("T1553.004", "Subvert Trust Controls: Install Root Certificate", "TA0005", "Making the host trust a false certificate.", ["@update-ca-certificates|update-ca-trust|certctl", r"/usr/local/share/ca-certificates|/etc/pki/ca-trust|ca-bundle\.crt|/etc/ssl/certs/\S+", r"\bopenssl\s+req\b.{0,60}-x509"]),
    ("T1497.001", "Virtualization/Sandbox Evasion: System Checks", "TA0005", "Checking whether this is a virtual machine or a trap.", ["@systemd-detect-virt|virt-what|dmidecode|facter|imvirt", r"/sys/class/dmi/id|/sys/firmware/efi|/proc/scsi", r"(?:grep|egrep).{0,60}(?:vmware|virtualbox|vbox|qemu|\bkvm\b|\bxen\b|hypervisor|vmm|honeypot|cowrie)"], 15.0),
    ("T1497.003", "Virtualization/Sandbox Evasion: Time Based Evasion", "TA0005", "Waiting until an analysis has ended.", ["@sleep::\\s+(?:\\d{3,}|\\d+[mhd])\\b"], 10.0),
    ("T1578.002", "Modify Cloud Compute Infrastructure: Create Cloud Instance", "TA0005", "Starting machines on the victim's account.", [r"\baws\b.{0,20}\bec2\s+(?:run-instances|create-launch-template|request-spot)", "@gcloud::\\s+compute\\s+instances\\s+create", "@az::\\s+vm\\s+create"]),
    ("T1578", "Modify Cloud Compute Infrastructure", "TA0005", "Copying or removing cloud machines and disks.", [r"\baws\b.{0,20}\bec2\s+(?:create-snapshot|modify-snapshot|terminate-instances|modify-instance-attribute|create-image|authorize-security-group\S*|delete-\S+)"]),
    # Credential Access
    ("T1003.008", "OS Credential Dumping: /etc/passwd and /etc/shadow", "TA0006", "Reading password hashes.", [r"/etc/(?:g?shadow|master\.passwd|security/passwd)\b-?", "@unshadow"]),
    ("T1003.007", "OS Credential Dumping: Proc Filesystem", "TA0006", "Reading secrets from the memory of programs.", [r"/proc/[^/]{1,20}/(?:maps|mem)\b", r"mimipenguin|swap_digger|\bgcore\b|procdump|dump_heap|\b3snake\b", r"@gdb::.{0,60}(?:-p|--pid|-batch)", r"\bstrings\b.{0,40}/dev/(?:k?mem|sd|nvme)"]),
    ("T1552.001", "Unsecured Credentials: Credentials In Files", "TA0006", "Reading passwords and tokens from files.", [SECRET_FILES, r"\bgrep\b.{0,120}(?:passw|secret|credential|api[_-]?key|token|pwd|private.key)", r"/proc/[^/\s]{1,20}/environ|/proc/\*/environ", r"\bfind\b.{0,160}(?:passw|secret|credential|token|\.conf['\"]?\s)", r"\bAKIA\w*"]),
    ("T1552.003", "Unsecured Credentials: Bash History", "TA0006", "Looking for passwords in the shell history.", ["@cat|grep|egrep|less|more|tail|head|strings|awk|sort|vim?|nano::[^>;|&]{0,120}(?:\\.\\w*_history|\\.history\\b|_history\\b)", r"\bfind\b.{0,120}_history\b"]),
    ("T1552.004", "Unsecured Credentials: Private Keys", "TA0006", "Searching for or copying keys.", [r"\bid_(?:rsa|dsa|ecdsa|ed25519)\b(?!\.pub)", r"(?<!cert)(?<!chain)(?<!\bca)\.(?:pem|p12|pfx|ppk|jks|keystore|gpg|asc)\b", r"\*\.key\b|\bserver\.key\b|/etc/ssl/private", r"\.gnupg\b", r"BEGIN\s+(?:RSA|OPENSSH|EC|DSA)?\s*PRIVATE", r"/etc/ssh/ssh_host_\w+_key\b(?!\.pub)"]),
    ("T1552.005", "Unsecured Credentials: Cloud Instance Metadata API", "TA0006", "Taking the role keys of a cloud machine.", [r"169\.254\.169\.254|169\.254\.170\.2|\[?fd00:ec2::254|metadata\.google\.internal|100\.100\.100\.200", r"latest/(?:meta-data|user-data|api/token|dynamic)|security-credentials"]),
    ("T1552.007", "Unsecured Credentials: Container API", "TA0006", "Reading secrets from Kubernetes or Docker.", ["@kubectl|oc::\\s+(?:-\\S+\\s+\\S+\\s+)*(?:get|describe|edit)\\s+.{0,40}secrets?\\b", r"/api/v1/(?:namespaces/[^/\s]+/)?secrets", r"\betcdctl\b.{0,80}\bget\b", r"/containers/[^/\s]+/(?:logs|json|env)"]),
    ("T1552", "Unsecured Credentials", "TA0006", "Reading passwords that a cloud service hands out.", [r"get-password-data|get-login-password|describe-db-instances\b.{0,60}password"]),
    ("T1555.006", "Credentials from Password Stores: Cloud Secrets Management Stores", "TA0006", "Reading a cloud secret store.", [r"\bsecretsmanager\s+(?:get|batch-get|list|describe)-secret\w*", r"\bssm\s+get-parameters?\S*", "@vault::\\s+(?:kv\\s+)?(?:get|read|list|login)\\b", r"\bkeyvault\s+secret\b|\bsecrets\s+versions\s+access\b"]),
    ("T1555.003", "Credentials from Password Stores: Credentials from Web Browsers", "TA0006", "Taking passwords saved in a browser.", [r"la[zZ]agne", r"logins\.json|key[34]\.db|Login\s?Data|firefox_decrypt|cookies\.sqlite"]),
    ("T1555", "Credentials from Password Stores", "TA0006", "Opening a password store.", [r"\bsecret-tool\b|gnome-keyring|\bkwallet\w*|\.kdbx\b|\.password-store|\.local/share/keyrings|\bkeyctl\b"]),
    ("T1110.001", "Brute Force: Password Guessing", "TA0006", "Trying many passwords for an account.", [r"@(?:hydra|medusa|ncrack|patator|crowbar|kerbrute|crackmapexec|netexec|nxc|sucrack)", r"sudo_bf|sudo_bruteforce|bruteforce|\bbf\.sh\b", r"\bopenssl\s+passwd\b.{0,80}\b(?:su|useradd)\b"]),
    ("T1110.002", "Brute Force: Password Cracking", "TA0006", "Cracking hashes.", ["@john|hashcat"]),
    ("T1110.003", "Brute Force: Password Spraying", "TA0006", "Trying one password on many accounts.", [r"spray", r"\bfor\s+(?:user|u|account)\w*\s+in\b.{0,200}\b(?:su|ssh|ldapsearch|kinit|smbclient)\b"]),
    ("T1110.004", "Brute Force: Credential Stuffing", "TA0006", "Trying a list of known logins.", [r"\bfor\b.{0,300}\bsshpass\b", r"credstuff|userpass|user:pass|combo.?list"]),
    ("T1040", "Network Sniffing", "TA0006", "Recording network traffic.", ["@tcpdump|tshark|dumpcap|ettercap|bettercap|ngrep|dsniff|wireshark|snoop", r"pcapdemo|pcap_open|AF_PACKET|SOCK_RAW"]),
    ("T1557", "Adversary-in-the-Middle", "TA0006", "Placing this host between two others.", ["@arpspoof|arp-spoof|mitmproxy|mitmdump|responder\\S*|dnsspoof|sslstrip", r"net\.ipv4\.ip_forward\s*=\s*1"]),
    ("T1056.001", "Input Capture: Keylogging", "TA0006", "Recording what users type.", [r"pam_tty_audit", r"\bxinput\s+(?:test|--test)|\blogkeys\b|\bxspy\b|\bshowkey\b|/dev/input/event", r"\bPROMPT_COMMAND=|\blogger\s+-t\b.{0,60}\$\{?USER|\bPS2=.{0,20}logger", r"\bauditctl\b.{0,80}execve"]),
    ("T1558", "Steal or Forge Kerberos Tickets", "TA0006", "Taking or making Kerberos tickets.", ["@klist|kinit|kvno|ktutil|impacket-\\w+", r"krb5cc|\.ccache\b|KRB5CCNAME|\.keytab\b|GetUserSPNs|ticketer"]),
    ("T1528", "Steal Application Access Token", "TA0006", "Asking a tool for its login token.", [r"print-access-token|get-access-token|\bgh\s+auth\s+token|sts\s+get-session-token|create\s+token\b"]),
    # Discovery
    ("T1082", "System Information Discovery", "TA0007", "Asking for system, kernel and hardware data.", ["@uname|hostnamectl|hostname|uptime|lscpu|lsb_release|lshw|free|df|lsblk|dmesg|nproc|arch|getconf|sw_vers|vmstat|kldstat|freebsd-version", r"/proc/(?:cpuinfo|meminfo|version|uptime|loadavg|partitions|cmdline)\b", r"/etc/(?:os-release|issue|lsb-release|debian_version|\*?-?release|redhat-release|machine-id|\*release)", "@env|printenv::\\s*(?:$|[|>;&])", "@set::\\s*(?:$|\\|)", r"@cat::\s+/etc/hostname"]),
    ("T1083", "File and Directory Discovery", "TA0007", "Listing files and folders.", ["@ls|ll|dir|vdir|tree|pwd|du|locate|mlocate|findmnt|stat|file::(?:\\s|$)", "@find::\\s+[/.~$\\w-]"]),
    ("T1049", "System Network Connections Discovery", "TA0007", "Listing open connections and ports.", ["@netstat|sockstat", "@ss::(?:\\s+-|\\s*$|\\s*\\|)", "@lsof::.{0,40}-\\w*i", "@who::\\s+-a", r"/proc/net/(?:tcp|udp|unix|raw)"]),
    ("T1016", "System Network Configuration Discovery", "TA0007", "Reading addresses, routes and name servers.", ["@ifconfig|route|nmcli|iwconfig|ethtool|resolvectl|scutil|networksetup::(?:\\s|$)", "@ip::\\s+(?:-\\S+\\s+)*(?:a|addr\\w*|r|ro\\w*|l|link|neigh\\w*|n|rule|maddr|tcp_metrics)\\b", "@arp", r"/etc/(?:resolv\.conf|network/interfaces|netplan|sysconfig/network\S*)|/sys/class/net|/proc/net/(?:arp|route|dev|fib_trie)", r"\b(?:ifconfig\.(?:me|co)|icanhazip\.com|checkip\.amazonaws\.com|api\.ipify\.org|ident\.me|ipecho\.net|myexternalip\.com|ip\.sb)\b"]),
    ("T1016.001", "System Network Configuration Discovery: Internet Connection Discovery", "TA0007", "Testing whether the internet can be reached.", ["@ping|ping6|fping|traceroute|tracepath|mtr::.{0,60}(?:8\\.8\\.\\d\\.\\d|1\\.1\\.1\\.1|1\\.0\\.0\\.1|9\\.9\\.9\\.9|google|cloudflare|bing|yahoo|baidu)", r"\bcurl\b.{0,60}(?:-I|--head|-m\s?\d).{0,60}(?:google|bing|cloudflare)\.com"]),
    ("T1018", "Remote System Discovery", "TA0007", "Looking for other machines.", ["@arp|nbtscan|arp-scan|netdiscover|fping|nmblookup", "@ip::\\s+(?:-\\S+\\s+)*(?:neigh\\w*|n|r|route|tcp_metrics)\\b", r"@(?:cat|grep|less|more|head|tail)::[^>;|&]{0,60}/etc/hosts\b", r"known_hosts\b", r"\bfor\b.{0,120}\bping\b", "@getent::\\s+hosts", "@netstat::\\s+-\\w*r", "@ldapsearch::.{0,200}computer"]),
    ("T1046", "Network Service Discovery", "TA0007", "Scanning for open ports.", ["@nmap|rustscan|fscan|unicornscan|naabu|zenmap", "@nc|ncat|netcat::\\s+(?:-\\S+\\s+)*-\\w*[zvn]\\w*\\b", "@telnet::\\s+\\S+\\s+\\d+", r"\bfor\b.{0,160}/dev/tcp/", r"\bport.?scan"]),
    ("T1033", "System Owner/User Discovery", "TA0007", "Asking who is logged in.", ["@whoami|w|users|logname|finger|last|lastb::(?:\\s|$|[|;>])", "@who::\\s*(?:$|[|;>-])", "@id::(?:\\s|$|[|;>])", r"\$\{?USER(?:NAME)?\b\}?\s*(?:$|;)"]),
    ("T1057", "Process Discovery", "TA0007", "Listing running programs.", ["@ps|top|htop|pstree|pgrep|pidof|atop::(?:\\s|$|[|;>])", r"/proc/(?:\*|\d+|\$\w+|\[0-9\]\S*)/(?:cmdline|status|exe|comm)", "@ls::\\s+(?:-\\S+\\s+)*/proc\\b"]),
    ("T1069.001", "Permission Groups Discovery: Local Groups", "TA0007", "Listing local groups.", ["@groups|dscl|dseditgroup::(?:\\s|$|[|;>])", r"/etc/group\b", "@getent::\\s+group", "@id::\\s+-\\w*G"]),
    ("T1069.002", "Permission Groups Discovery: Domain Groups", "TA0007", "Listing directory groups.", [r"\bldapsearch\b.{0,300}group", "@net::\\s+(?:ads|rpc)\\s+group", "@wbinfo::\\s+-g"]),
    ("T1087.001", "Account Discovery: Local Account", "TA0007", "Listing local users.", [r"/etc/passwd\b", "@getent::\\s+passwd", "@lslogins|lastlog|compgen::(?:\\s|$)", r"@ls::\s+(?:-\S+\s+)*/home\b", r"@lsof::.{0,20}-u", "@cat::\\s+/etc/sudoers"]),
    ("T1087.002", "Account Discovery: Domain Account", "TA0007", "Listing directory users.", ["@ldapsearch|ldapdomaindump|enum4linux\\S*|rpcclient|windapsearch|bloodhound-python|adidnsdump", "@samba-tool::\\s+user\\s+list", "@net::\\s+(?:ads|rpc)\\s+(?:user|info)", "@wbinfo::\\s+-u"]),
    ("T1087.004", "Account Discovery: Cloud Account", "TA0007", "Listing cloud users and roles.", [r"\bsts\s+get-caller-identity", r"\biam\s+(?:list|get)-(?:users?|roles?|account\S*|groups?|policies|attached\S*|role-policy|user-policy|access-key\S*)", "@az::\\s+(?:ad\\s+user|account)\\s+(?:list|show)", "@gcloud::\\s+(?:iam|auth\\s+list|projects\\s+get-iam-policy)"]),
    ("T1580", "Cloud Infrastructure Discovery", "TA0007", "Listing cloud machines and networks.", [r"\baws\b.{0,40}\b(?:ec2|rds|eks|ecs|lambda|elbv2|autoscaling|cloudformation)\s+(?:describe|list|get)-?\w*", r"aws\.discovery\S*|enumerate-from-instance", "@gcloud::\\s+compute\\s+\\S+\\s+list", "@az::\\s+(?:vm|resource|network)\\s+list"]),
    ("T1619", "Cloud Storage Object Discovery", "TA0007", "Listing cloud storage.", [r"\baws\b.{0,40}\bs3\s+ls\b", r"\bs3api\s+(?:list|get-bucket|head)-?\w*", "@gsutil::\\s+ls", r"\bstorage\s+(?:blob|container)\s+list"]),
    ("T1613", "Container and Resource Discovery", "TA0007", "Looking at containers and clusters.", ["@kubectl|oc::\\s+(?:-\\S+\\s+\\S+\\s+)*(?:get|describe|cluster-info|api-resources|config|version|top|auth\\s+can-i)\\b", "@docker|podman|crictl|nerdctl|ctr::\\s+(?:container\\s+|image\\s+|network\\s+|volume\\s+)?(?:ps|ls|images|inspect|info|version|stats)\\b", r"/proc/(?:1|self)/(?:cgroup|mountinfo|sched)\b|/\.dockerenv\b|/run/\.containerenv", r"/var/run/secrets/kubernetes\.io(?!/serviceaccount/token)", r"docker\.sock", r"/api/v1/(?:namespaces|pods|nodes)\b"]),
    ("T1135", "Network Share Discovery", "TA0007", "Looking for shared folders.", ["@smbstatus|showmount|smbmap|nfsstat", "@smbclient::.{0,60}-L", "@findmnt::.{0,30}-t\\s+(?:nfs|cifs|smb)", r"/etc/(?:exports|samba)\b", r"\bmount\b.{0,40}grep.{0,20}(?:nfs|cifs)"]),
    ("T1201", "Password Policy Discovery", "TA0007", "Reading the password rules.", [r"@(?:cat|grep|less|more|head|tail)::[^>;|&]{0,80}/etc/pam\.(?:d|conf)", r"pwquality\.conf|/etc/login\.defs|/etc/security/", "@chage::\\s+-l", r"password.?policy"]),
    ("T1217", "Browser Information Discovery", "TA0007", "Reading bookmarks and history of browsers.", [r"places\.sqlite|/Bookmarks\b|\.mozilla|\.config/(?:google-chrome|chromium|BraveSoftware)"]),
    ("T1518.001", "Software Discovery: Security Software Discovery", "TA0007", "Looking for security software.", [r"@(?:pgrep|ps|grep|egrep|which|dpkg|rpm|ls|find|systemctl|command)::.{0,160}" + SECURITY_TOOLS, r"\|\s*grep\b.{0,100}" + SECURITY_TOOLS, "@getenforce|sestatus|aa-status", "@ufw::\\s+status", "@ip6?tables::\\s+(?:-\\S+\\s+)*-(?:L|S)\\b", "@nft::\\s+list"]),
    ("T1518", "Software Discovery", "TA0007", "Listing installed programs.", ["@dpkg::\\s+(?:-l|--list|--get-selections)", "@rpm::\\s+-qa?", "@apt|snap|pip3?|npm|gem|flatpak::\\s+list\\b", "@which|whereis::\\s+\\S", r"\bcommand\s+-v\b", r"\s--version\b"]),
    ("T1007", "System Service Discovery", "TA0007", "Listing services.", ["@systemctl::\\s+(?:--\\S+\\s+)*(?:list-\\w+|status|show|is-active|cat|$|-)", "@service::\\s+(?:--status-all|\\S+\\s+status)", "@chkconfig::\\s+--list", "@initctl::\\s+list"]),
    ("T1614", "System Location Discovery", "TA0007", "Asking in which country the host stands.", [r"ipinfo\.io|ip-api\.com|ipapi\.co|geoip|freegeoip|ifconfig\.co/country|ipgeolocation"]),
    ("T1614.001", "System Location Discovery: System Language Discovery", "TA0007", "Asking for language and keyboard.", ["@locale|localectl", r"/etc/(?:default/)?locale(?:\.conf|\.gen)?\b", r"\bLANG(?:UAGE)?\b(?!=)|\$LC_|/etc/default/keyboard"]),
    ("T1124", "System Time Discovery", "TA0007", "Asking for time and time zone.", ["@date::\\s*(?:$|[|;>&]|\\+|-u)", "@timedatectl|hwclock", r"/etc/(?:timezone|localtime)\b"], 5.0),
    ("T1652", "Device Driver Discovery", "TA0007", "Listing kernel modules.", ["@lsmod|modinfo", r"/proc/modules\b|/lib/modules/"]),
    ("T1120", "Peripheral Device Discovery", "TA0007", "Listing attached devices.", ["@lsusb|lspci|lsscsi"]),
    ("T1654", "Log Enumeration", "TA0007", "Reading logs.", [r"@(?:cat|tail|head|less|more|grep|egrep|zcat|zgrep|awk|strings)::[^>;|&]{0,120}/var/log/", "@journalctl::(?!.{0,60}--(?:vacuum|rotate|flush))", "@lastb|ausearch|aureport"]),
    ("T1622", "Debugger Evasion", "TA0007", "Checking whether a debugger watches.", [r"\bTracerPid\b"]),
    # Lateral Movement
    ("T1021.004", "Remote Services: SSH", "TA0008", "Logging in to another machine.", [r"@ssh::\s+(?!-V\b)(?:-\S+\s+(?:\S+\s+)?)*[\w.-]+@", "@ssh::\\s+(?!-)[\\w.-]+(?:\\s|$)", "@sshpass|autossh|clusterssh|pssh|ansible"]),
    ("T1021.002", "Remote Services: SMB/Windows Admin Shares", "TA0008", "Opening a Windows share.", ["@smbclient::\\s+(?:-\\S+\\s+)*['\"]?//", "@mount\\.cifs|psexec\\S*|smbexec\\S*|wmiexec\\S*"]),
    ("T1550.001", "Use Alternate Authentication Material: Application Access Token", "TA0008", "Using a stolen token.", [r"\bkubectl\b.{0,200}--token", r"\bsts\s+assume-role", r"Authorization:\s*(?:Bearer|token)\b", r"\b(?:AWS_SESSION_TOKEN|AWS_ACCESS_KEY_ID|AWS_SECRET_ACCESS_KEY|KUBE_TOKEN|GITHUB_TOKEN|GH_TOKEN|VAULT_TOKEN)=", r"\baws\s+configure\s+(?:set|import)"]),
    ("T1563.001", "Remote Service Session Hijacking: SSH Hijacking", "TA0008", "Using the SSH agent of another user.", [r"\bSSH_AUTH_SOCK=\S", r"/tmp/ssh-\S+/agent"]),
    ("T1570", "Lateral Tool Transfer", "TA0008", "Copying tools to another internal machine.", [r"@(?:scp|rsync|sftp)::.{0,200}@(?:10\.|192\.168\.|172\.(?:1[6-9]|2\d|3[01])\.)"]),
    # Collection
    ("T1560.001", "Archive Collected Data: Archive via Utility", "TA0009", "Packing files.", ["@tar::\\s+(?:-\\S+\\s+)*-?-?\\w*c\\w*\\b", "@zip|7za?|rar|gzip|bzip2|xz|zstd::\\s+(?!-d\\b|--decompress|-t\\b|-l\\b)\\S", r"\bopenssl\s+enc\b.{0,80}\s-in\b"]),
    ("T1560.002", "Archive Collected Data: Archive via Library", "TA0009", "Packing files with a script.", [r"\b(?:zipfile|tarfile|gzip|bz2|lzma|zlib)\b.{0,200}(?:open|write|compress|add)\b|import\s+(?:zipfile|tarfile|gzip|bz2|zlib)|from\s+zipfile"]),
    ("T1005", "Data from Local System", "TA0009", "Copying databases and documents.", ["@mysqldump|pg_dump\\w*|mongodump|mongoexport|sqlite3::(?:\\s|$)", "@redis-cli::.{0,60}(?:save|keys|--rdb|dump|get|hgetall|scan)\\b", "@mysql|psql::.{0,200}(?:select|copy|show|dump|\\\\l|\\\\d)", r"\S+\.(?:sqlite3?|db|mdb)\b", "@cp|cat::\\s.{0,120}(?:customer|payroll|invoice|backup|\\.xlsx?|\\.docx?|\\.pdf)"]),
    ("T1074.001", "Data Staged: Local Data Staging", "TA0009", "Collecting files in one place before taking them out.", [r"(?:/tmp|/var/tmp|/dev/shm)/\S*(?:stag|loot|creds|exfil|collect|GnuPG)", r"-exec\s+(?:cp|rsync|gcp|cat|tar|zip)\b.{0,120}(?:/tmp|/var/tmp|/dev/shm)"]),
    ("T1113", "Screen Capture", "TA0009", "Taking a picture of the screen.", ["@xwd|xwud|scrot|gnome-screenshot|fbgrab|maim|spectacle|flameshot|import::(?:\\s|$)", r"x11grab"]),
    ("T1115", "Clipboard Data", "TA0009", "Reading the clipboard.", ["@xclip|xsel|wl-paste|pbpaste"]),
    ("T1114.001", "Email Collection: Local Email Collection", "TA0009", "Reading mail files.", [r"@(?:cat|grep|less|more|head|tail|strings)::[^>;|&]{0,80}(?:/var/(?:spool/)?mail/|\.mbox\b|/Maildir)"]),
    ("T1119", "Automated Collection", "TA0009", "Collecting files with a loop or a search that copies.", [r"\bfind\b.{0,200}-exec\s+(?:cp|rsync|mv|tar|zip)\b", r"\bfind\b.{0,200}\|\s*(?:xargs\s+(?:-\S+\s+)*)?(?:tar|cp|zip|cpio|rsync)\b"]),
    ("T1125", "Video Capture", "TA0009", "Recording the camera.", [r"/dev/video\d|\bfswebcam\b|\bv4l2-ctl\b"]),
    ("T1123", "Audio Capture", "TA0009", "Recording sound.", ["@arecord|parecord|rec::\\s"]),
    ("T1530", "Data from Cloud Storage", "TA0009", "Downloading from cloud storage.", [r"\bs3\s+(?:cp|sync|mv)\s+(?:--\S+\s+)*s3://", r"\bs3api\s+get-object\b", "@gsutil::.{0,20}(?:cp|rsync)\\s+(?:-\\S+\\s+)*gs://", r"\bstorage\s+blob\s+download"]),
    # Command and Control
    ("T1105", "Ingress Tool Transfer", "TA0011", "Downloading a tool.", ["@wget|tftp|ftpget|axel|aria2c|lwp-download|fetch::\\s+\\S", r"\bcurl\b.{0,400}(?:\s-\w*[oO]\b|\s--output|\s--remote-name|\s>>?\s*\S)", r"\bcurl\b.{0,300}\|\s*(?:sudo\s+)?(?:\S*/)?(?:ba|z|a|da)?sh\b|\b(?:ba)?sh\s+<\(\s*(?:curl|wget)|\$\(\s*(?:curl|wget)\b", "@scp|rsync|sftp|ftp::.{0,300}(?:@|\\S:)\\S*", "@git::\\s+clone", r"urlretrieve|urlopen|requests\.get|wget\.download|\bgetstore\b", r"/dev/tcp/.{0,80}>\s*\S+", "@whois::.{0,60}-h\\s", "@nc|ncat|netcat::.{0,80}>\\s*\\S+", "@curl::.{0,300}\\.(?:sh|py|pl|elf|bin|x86|arm\\d?|mips\\w*|gz|tgz|so|zip)\\b"]),
    ("T1071.001", "Application Layer Protocol: Web Protocols", "TA0011", "Talking to a server over HTTP.", [r"\bcurl\b.{0,200}(?:\s-A\b|--user-agent|\s-H\s*['\"]?User-Agent)", r"\bwget\b.{0,200}(?:\s-U\b|--user-agent)", r"\bcurl\b.{0,200}https?://\d{1,3}(?:\.\d{1,3}){3}(?!\S*(?:latest|169\.254))"], 20.0),
    ("T1095", "Non-Application Layer Protocol", "TA0011", "Opening a raw connection back to the attacker.", [r"/dev/(?:tcp|udp)/", "@nc|ncat|netcat::.{0,120}(?:\\s-\\w*[ec]\\b|--exec|--sh-exec)", r"\bmkfifo\b.{0,160}\b(?:nc|ncat|netcat|telnet|openssl)\b", r"socket\.socket|IO::Socket|TCPSocket|fsockopen|net\.connect|SOCK_STREAM", "@socat::.{0,160}(?:exec|system|pty)", "@telnet::.{0,80}\\|\\s*/bin/(?:ba)?sh"]),
    ("T1571", "Non-Standard Port", "TA0011", "Talking HTTP on an unusual port.", [r"https?://[^/\s:'\"]{1,120}:(?!80\b|443\b|8080\b|8443\b)\d{2,5}\b"], 20.0),
    ("T1572", "Protocol Tunneling", "TA0011", "Hiding traffic inside a tunnel.", [r"@ssh|autossh::.{0,200}\s-\w*[RLD]\s*\S*\d", "@chisel|ngrok|cloudflared|iodine|dnscat2?|dns2tcp|frpc?|frps|bore|gost|ligolo\\S*|wstunnel|stunnel\\d?|localtunnel|lt|inlets|rathole", r"devtunnel|trycloudflare|\bgsocket\b|gs-netcat"]),
    ("T1090", "Proxy", "TA0011", "Sending traffic through another host.", [r"\b(?:https?|all|socks\d?|ftp)_proxy=|\b(?:HTTPS?|ALL)_PROXY=", "@proxychains\\d?|tor|torify|torsocks|privoxy|3proxy|squid|polipo", r"--(?:socks\w*|proxy)\b|\.onion\b|tor2web|\bcurl\b.{0,60}\s-x\s", "@socat::.{0,80}tcp\\d?-listen", "@redsocks|sshuttle|microsocks"]),
    ("T1090.001", "Proxy: Internal Proxy", "TA0011", "Sending traffic through a proxy on this machine or in this network.", [r"(?i:_proxy)=\S*(?:127\.0\.0\.1|localhost|10\.|192\.168\.|172\.(?:1[6-9]|2\d|3[01])\.)"]),
    ("T1102", "Web Service", "TA0011", "Using a public service as command channel.", [r"pastebin\.com|paste\.(?:rs|ee)|hastebin|ghostbin|dpaste|ix\.io|sprunge\.us|termbin\.com|api\.telegram\.org|t\.me/|gist\.github|raw\.githubusercontent\.com\S*(?:c2|cmd|task)"]),
    ("T1132.001", "Data Encoding: Standard Encoding", "TA0011", "Sending data as Base64.", [r"\bbase64\b(?!\s+(?:-\w*[dD]\b|--decode))", r"\bb64encode\b|\bencode_base64\b", r"@curl::.{0,200}\b[A-Za-z0-9+/]{12,}={1,2}"], 15.0),
    ("T1001.002", "Data Obfuscation: Steganography", "TA0011", "Hiding data in a picture.", ["@steghide|stegsnow|outguess|zsteg|stegosuite", r"(?:\.(?:jpe?g|png|gif|bmp)\b.{0,200}(?:base64|xxd|strings|binwalk))|(?:(?:base64|xxd).{0,300}\.(?:jpe?g|png|gif|bmp)\b)"]),
    ("T1573", "Encrypted Channel", "TA0011", "Opening an encrypted connection by hand.", [r"\bopenssl\s+s_client\b", "@cryptcat|sbd|ncat::.{0,60}(?:--ssl|-k\\s)"]),
    ("T1219", "Remote Access Software", "TA0011", "Installing remote control software.", [r"teamviewer|anydesk|rustdesk|\btmate\b|x11vnc|meshagent|\bvncserver\b|splashtop|ammyy"]),
    # Exfiltration
    ("T1048", "Exfiltration Over Alternative Protocol", "TA0010", "Sending archives over SSH or DNS.", [r"\btar\b.{0,300}\|\s*(?:openssl\b.{0,120}\|\s*)?ssh\b", r"@ssh::.{0,200}\btar\b", r"\b(?:dig|nslookup|host)\b.{0,60}\$\(", r"\bfor\b.{0,200}\bdig\b"]),
    ("T1048.002", "Exfiltration Over Asymmetric Encrypted Non-C2 Protocol", "TA0010", "Uploading over HTTPS.", [r"\bcurl\b.{0,300}(?:\s-F\b|\s-T\b|--form\b|--upload-file|--data-binary|\s-d\s*['\"]?@).{0,300}https://", r"\bwget\b.{0,200}--post-(?:data|file).{0,300}https://"]),
    ("T1048.003", "Exfiltration Over Unencrypted Non-C2 Protocol", "TA0010", "Uploading without encryption.", [r"\bcurl\b.{0,300}(?:\s-T\b|--upload-file|\s-F\b|--data-binary|\s-d\s*['\"]?@)", r"\bcurl\b.{0,200}-X\s*POST.{0,200}(?:-d|--data\S*)\s*['\"]?@", r"\bwget\b.{0,200}--post-file", r"@(?:nc|ncat|netcat)::.{0,120}<\s*\S+", r"\|\s*(?:nc|ncat|netcat)\s+(?:-\S+\s+)*\S+\s+\d+", r"@scp|rsync::\s+(?:-\S+\s+)*(?!\S*[@:])\S+\s+\S+@\S+:", r"@(?:ftp|lftp|ftpput|tftp)::.{0,120}\bput\b", r"\bpython\S*\s+-m\s+(?:http\.server|SimpleHTTPServer)"]),
    ("T1567", "Exfiltration Over Web Service", "TA0010", "Uploading to a public service.", [r"transfer\.sh|file\.io|anonfiles|gofile\.io|0x0\.st|bashupload\.com|temp\.sh|oshi\.at|api\.telegram\.org/bot\S*send(?:Document|Message)"]),
    ("T1567.002", "Exfiltration Over Web Service: Exfiltration to Cloud Storage", "TA0010", "Uploading to cloud storage.", ["@rclone|megaput|mega-put|gdrive|dropbox_uploader\\S*", r"\bs3\s+(?:cp|sync|mv)\s+(?:--\S+\s+)*(?!s3://)\S+\s+s3://", "@gsutil::.{0,20}cp\\s+(?!gs://)\\S+\\s+gs://"]),
    ("T1567.004", "Exfiltration Over Web Service: Exfiltration Over Webhook", "TA0010", "Uploading to a chat webhook.", [r"discord(?:app)?\.com/api|hooks\.slack\.com|webhook\.site|webhook\.office\.com"]),
    ("T1030", "Data Transfer Size Limits", "TA0010", "Cutting data into small pieces.", ["@split::\\s+(?:-\\S+\\s+)*-?-?b", r"\bdd\b.{0,120}bs=\d+.{0,60}skip="]),
    # Impact
    ("T1496", "Resource Hijacking", "TA0040", "Using the machine to mine coins.", [r"xmr(?:ig|rig|-stak)?\b|xmrig|stratum\+?\w*://|minergate|cryptonight|\brandomx\b|\brx/0\b|\bminerd\b|cpuminer|nanominer|supportxmr|nicehash|moneroocean|--donate-level|\bcoinhive\b|kinsing|kdevtmpfsi", r"\byes\s*>\s*/dev/null", "@stress|stress-ng|sysbench"]),
    ("T1486", "Data Encrypted for Impact", "TA0040", "Encrypting files for ransom.", [r"\bgpg\b.{0,120}(?:\s-c\b|--symmetric|--encrypt|\s-e\b)", r"\bopenssl\s+(?:enc\s+)?-?aes-?\d+\S*.{0,200}(?:\s-e\b|\s-in\b|-salt|-pass)", r"\bopenssl\s+(?:rsautl|pkeyutl|rand|genrsa|rsa)\b.{0,120}(?:encrypt|-out)", r"ransom|\bccrypt\b|README.{0,20}DECRYPT|\.locked\b|\.encrypted\b", r"@(?:7za?|zip)::.{0,60}\s-(?:p|P|e)\S"]),
    ("T1485", "Data Destruction", "TA0040", "Destroying files.", [r"\brm\s+(?:-\S+\s+)*(?:/|/\*|~|\$HOME|/(?:etc|var|home|usr|boot|opt|srv))(?:/?\*?)(?:\s|$|;)|--no-preserve-root", r"\bdd\b.{0,120}(?:if=/dev/(?:zero|u?random).{0,80}of=(?!/tmp|\./)/|of=(?!/tmp)/\S*.{0,80}if=/dev/(?:zero|u?random))", r"\bshred\b.{0,60}\s-\w*[uz]", r"@aws::.{0,60}(?:delete-bucket|s3\s+rb|s3\s+rm|delete-db\S*|delete-object\S*)", r"\bDROP\s+(?:DATABASE|TABLE)\b|\bFLUSHALL\b"]),
    ("T1561", "Disk Wipe", "TA0040", "Overwriting a disk.", [r"of=/dev/(?:sd|nvme|xvd|vd|hd|mapper)", "@mkfs\\S*|wipefs|blkdiscard|sgdisk|sfdisk::\\s"]),
    ("T1489", "Service Stop", "TA0040", "Stopping services or rival programs.", ["@systemctl::\\s+(?:--\\S+\\s+)*(?:stop|disable|mask|kill)\\b", "@service::\\s+\\S+\\s+stop", "@pkill|killall|skill|kill::\\s+\\S", r"\becho\s+['\"]?[ei]['\"]?\s*>\s*/proc/sysrq-trigger", "@docker|podman::\\s+(?:stop|kill|rm|pause)\\b"], 30.0),
    ("T1529", "System Shutdown/Reboot", "TA0040", "Switching the machine off.", ["@shutdown|reboot|poweroff|halt", "@init|telinit::\\s+[06]\\b", "@systemctl::\\s+(?:poweroff|reboot|halt|kexec)\\b", r"/proc/sysrq-trigger"]),
    ("T1531", "Account Access Removal", "TA0040", "Locking users out.", ["@userdel|deluser|pw::\\s+\\S", "@passwd::\\s+(?:-l|--lock)\\b", "@usermod::.{0,40}(?:-L|--lock|--expiredate|\\s-e)\\b", "@chage::\\s+-E", "@pkill::.{0,20}-u\\s"]),
    ("T1490", "Inhibit System Recovery", "TA0040", "Deleting backups.", [r"\brm\b.{0,120}(?:backup|snapshot|\.bak\b)", r"delete-(?:snapshot|recovery-point|backup)\S*", "@lvremove|vgremove", r"\bbtrfs\s+subvolume\s+delete"]),
    ("T1498", "Network Denial of Service", "TA0040", "Flooding another network.", [r"\b(?:udp|syn|icmp|http)[-_ ]?flood|\bmirai\b|\bgafgyt\b|\btsunami\b", "@hping3::.{0,80}--flood"]),
    ("T1499", "Endpoint Denial of Service", "TA0040", "Exhausting the machine or another service.", [r":\(\)\s*\{\s*:\s*\|\s*:", "@hping3|slowloris\\S*|siege|t50|goldeneye\\S*|slowhttptest", "@ab|wrk::\\s+-\\w"]),
    ("T1491.001", "Defacement: Internal Defacement", "TA0040", "Replacing the start page.", [r">\s*/var/www/\S*index\.(?:html?|php)\b", r">\s*/etc/motd\b"]),
]

# Where a command can start: line start, after ; | & ( ` { and $( , after "sh -c '" and find -exec.
_START = re.compile(r"(?:^|[;|&(`{\n]|(?<=\s)-\w*c\s+[\"']|(?<=\s)-(?:exec|execdir|ok)\s)")
_WORD = re.compile(r"[ \t]*(?:!\s+)?(?:\w+=(?:\$\([^)]*\)|\"[^\"]*\"|'[^']*'|[^\s;|&]*)[ \t]+)*[\"']?(?:[\w.~${}*-]*/)*([\w.+*-]+)(?![\w=]|\S*\()")
_WRAPPERS = frozenset("sudo doas then do else elif if while until exec nohup time env xargs busybox command setsid eval nice ionice timeout stdbuf builtin".split())
_OPTIONS = re.compile(r"(?:[ \t]+(?:-\S+|\d+[smhd]?|\w+=\S*|root)(?=\s))*")


def _compile(signature: str) -> Tuple[Any, Pattern[str]]:
    if signature.startswith("@"):
        names, _, rest = signature[1:].partition("::")
        return re.compile(f"(?:{names})"), re.compile(rest)
    return None, re.compile(signature)


MITRE_TECHNIQUES: Dict[str, Dict[str, Any]] = {
    row[0]: {"name": row[1], "tactic": row[2], "description": row[3], "patterns": row[4],
             "weight": row[5] if len(row) > 5 else MITRE_TACTICS[row[2]]["weight"]} for row in _TABLE}
_BY_PROGRAM: List[Tuple[Pattern[str], Pattern[str], str]] = []      # program names, rest of the line, technique
_ANYWHERE: List[Tuple[Pattern[str], str]] = []
for _row in _TABLE:
    for _signature in _row[4]:
        _names, _rest = _compile(_signature)
        if _names is None:
            _ANYWHERE.append((_rest, _row[0]))
        else:
            _BY_PROGRAM.append((_names, _rest, _row[0]))
DEFAULT_TECHNIQUE = "T1059.004"
DEFAULT_WEIGHT = 5.0                          # an input line that no signature matches


@lru_cache(maxsize=4096)
def _signatures_of(program: str) -> Tuple[Tuple[Pattern[str], str], ...]:
    return tuple((rest, technique) for names, rest, technique in _BY_PROGRAM if names.fullmatch(program))


def programs(command: str) -> List[Tuple[str, int]]:
    """Every program of a command line or script with the position where its arguments begin."""
    found: List[Tuple[str, int]] = []
    for start in _START.finditer(command):
        at = start.end()
        for _ in range(8):
            word = _WORD.match(command, at)
            if not word:
                break
            found.append((word.group(1), word.end()))
            if word.group(1) not in _WRAPPERS:
                break
            at = _OPTIONS.match(command, word.end()).end()
    return found


def find_techniques(command: str) -> Dict[str, int]:
    """Technique -> number of its signatures that match."""
    hits: Dict[str, int] = {}
    seen = set()
    for program, end in programs(command):
        for rest, technique in _signatures_of(program):
            if (rest, technique) not in seen and rest.match(command, end):
                seen.add((rest, technique))
                hits[technique] = hits.get(technique, 0) + 1
    for pattern, technique in _ANYWHERE:
        if pattern.search(command):
            hits[technique] = hits.get(technique, 0) + 1
    return hits


def get_technique_info(tech_id: str) -> Dict[str, Any]:
    tech_id = tech_id if tech_id in MITRE_TECHNIQUES else DEFAULT_TECHNIQUE
    info = MITRE_TECHNIQUES[tech_id]
    tactic = MITRE_TACTICS[info["tactic"]]
    return {"technique_id": tech_id, "technique_name": info["name"], "tactic_id": info["tactic"], "tactic_name": tactic["name"],
            "weight": info["weight"], "color": tactic["color"], "description": info["description"]}


def catalogue() -> Dict[str, Dict[str, Any]]:
    """The techniques without their signatures, for the interface."""
    return {tech_id: {"name": t["name"], "tactic": t["tactic"], "weight": t["weight"], "description": t["description"], "signatures": len(t["patterns"])}
            for tech_id, t in MITRE_TECHNIQUES.items()}

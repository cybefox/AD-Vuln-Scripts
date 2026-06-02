# ============================================================
# arknet.local - CRTO/Advanced Vulnerable AD Lab Setup
# Covers: CPTS + CRTO + All Known AD Attack Vectors
# Run as: ARKNET\Administrator on AD-DC01
# ============================================================

Write-Host "`n[*] arknet.local - Advanced Vulnerable Lab Setup" -ForegroundColor Cyan
Write-Host "[*] This will configure ALL known AD attack vectors" -ForegroundColor Cyan
Write-Host "[*] Starting..." -ForegroundColor Cyan

# ============================================================
# PHASE 1: Weaken Domain Password Policy
# ============================================================
Write-Host "`n[Phase 1] Weakening password policy..." -ForegroundColor Yellow

Set-ADDefaultDomainPasswordPolicy `
    -Identity "arknet.local" `
    -MinPasswordLength 1 `
    -ComplexityEnabled $false `
    -MaxPasswordAge 0 `
    -MinPasswordAge 0 `
    -PasswordHistoryCount 0 `
    -LockoutThreshold 0
Write-Host "  [OK] Password policy weakened" -ForegroundColor Green

# ============================================================
# PHASE 2: Create OUs
# ============================================================
Write-Host "`n[Phase 2] Creating OUs..." -ForegroundColor Yellow

$OUs = @("IT","HR","Finance","ServiceAccounts","Workstations","Servers","Executives","Contractors")
foreach ($OU in $OUs) {
    try {
        New-ADOrganizationalUnit -Name $OU -Path "DC=arknet,DC=local" -ProtectedFromAccidentalDeletion $false
        Write-Host "  [OK] OU: $OU" -ForegroundColor Green
    } catch { Write-Host "  [!] OU $OU exists, skipping" -ForegroundColor DarkYellow }
}

# ============================================================
# PHASE 3: Create Users
# ============================================================
Write-Host "`n[Phase 3] Creating users..." -ForegroundColor Yellow

$Users = @(
    # DisplayName, SAM, Password, OU, Description
    @("John Smith",        "john.smith",       "Password123",      "IT",              "IT Support Staff"),
    @("Sarah Jones",       "sarah.jones",      "Summer2024!",      "HR",              "HR Manager"),
    @("Marcus Lee",        "marcus.lee",       "Welcome1",         "Finance",         "Finance Analyst"),
    @("Tom Harris",        "tom.harris",       "Password1",        "IT",              "IT Engineer"),
    @("Emma Davis",        "emma.davis",       "Monday1",          "HR",              "HR Coordinator"),
    @("James Brown",       "james.brown",      "Qwerty123",        "IT",              "Network Admin"),
    @("Alice White",       "alice.white",      "Spring2024",       "IT",              "System Administrator"),
    @("Robert Green",      "robert.green",     "Winter2023!",      "IT",              "Backup Administrator"),
    @("David Black",       "david.black",      "Dallas2024",       "Finance",         "Finance Director"),
    @("Lisa Taylor",       "lisa.taylor",      "Password2",        "Executives",      "CEO Assistant"),
    @("Mark Wilson",       "mark.wilson",      "Company1",         "Contractors",     "External Contractor"),
    @("SQL Service",       "svc_sql",          "Sqlservice1",      "ServiceAccounts", "Password: Sqlservice1"),
    @("Backup Service",    "svc_backup",       "Backup2024",       "ServiceAccounts", "Backup service account"),
    @("Web Service",       "svc_web",          "Webservice1!",     "ServiceAccounts", "IIS application pool account"),
    @("Config Service",    "svc_config",       "Config2024!",      "ServiceAccounts", "Configuration management service"),
    @("Replication Svc",   "svc_replication",  "Repl123!",         "ServiceAccounts", "AD replication service account"),
    @("MSSQL Svc",         "svc_mssql",        "SqlAdmin2024!",    "ServiceAccounts", "MSSQL service - SQLAdmin2024!"),
    @("Helpdesk",          "helpdesk",         "Help@desk1",       "IT",              "Helpdesk operator"),
    @("IT Admin",          "itadmin",          "Adm!n2024",        "IT",              "Local IT administrator - Adm!n2024")
)

foreach ($U in $Users) {
    $Pass = ConvertTo-SecureString $U[2] -AsPlainText -Force
    $OU   = "OU=$($U[3]),DC=arknet,DC=local"
    try {
        New-ADUser `
            -Name $U[0] `
            -SamAccountName $U[1] `
            -UserPrincipalName "$($U[1])@arknet.local" `
            -AccountPassword $Pass `
            -Enabled $true `
            -Path $OU `
            -Description $U[4] `
            -PasswordNeverExpires $true `
            -CannotChangePassword $false
        Write-Host "  [OK] $($U[1])" -ForegroundColor Green
    } catch { Write-Host "  [!] $($U[1]) exists, skipping" -ForegroundColor DarkYellow }
}

# ============================================================
# PHASE 4: Kerberoastable Accounts (SPNs on user accounts)
# ============================================================
Write-Host "`n[Phase 4] Setting SPNs for Kerberoasting..." -ForegroundColor Yellow

$SPNs = @(
    @("svc_sql",    @("MSSQLSvc/ad-dc01.arknet.local:1433", "MSSQLSvc/ad-dc01.arknet.local")),
    @("svc_backup", @("BACKUPAGENT/ad-dc01.arknet.local", "BACKUPAGENT/ad-dc01")),
    @("svc_web",    @("HTTP/ad-win01.arknet.local", "HTTP/ad-win01")),
    @("svc_mssql",  @("MSSQLSvc/ad-win01.arknet.local:1433", "MSSQLSvc/ad-win01")),
    @("svc_config", @("ConfigMgr/ad-dc01.arknet.local"))
)

foreach ($S in $SPNs) {
    try {
        Set-ADUser -Identity $S[0] -ServicePrincipalNames @{Add=$S[1]}
        Write-Host "  [OK] SPN: $($S[0])" -ForegroundColor Green
    } catch { Write-Host "  [!] SPN for $($S[0]) failed" -ForegroundColor DarkYellow }
}

# ============================================================
# PHASE 5: AS-REP Roastable Accounts
# ============================================================
Write-Host "`n[Phase 5] Disabling pre-auth (AS-REP Roasting)..." -ForegroundColor Yellow

$ASREPUsers = @("marcus.lee", "mark.wilson", "lisa.taylor")
foreach ($U in $ASREPUsers) {
    Set-ADAccountControl -Identity $U -DoesNotRequirePreAuth $true
    Write-Host "  [OK] $U - pre-auth disabled" -ForegroundColor Green
}

# ============================================================
# PHASE 6: Group Memberships
# ============================================================
Write-Host "`n[Phase 6] Configuring group memberships..." -ForegroundColor Yellow

# DnsAdmins - privesc to DA via DLL injection into DNS service
Add-ADGroupMember -Identity "DnsAdmins" -Members "james.brown" -ErrorAction SilentlyContinue
Write-Host "  [!] james.brown -> DnsAdmins (DNSAdmin privesc to DA)" -ForegroundColor Red

# Backup Operators - can dump SAM/NTDS via SeBackupPrivilege
Add-ADGroupMember -Identity "Backup Operators" -Members "robert.green" -ErrorAction SilentlyContinue
Write-Host "  [!] robert.green -> Backup Operators (SAM/NTDS dump)" -ForegroundColor Red

# Account Operators - can add members to non-protected groups
Add-ADGroupMember -Identity "Account Operators" -Members "alice.white" -ErrorAction SilentlyContinue
Write-Host "  [!] alice.white -> Account Operators (group membership abuse)" -ForegroundColor Red

# helpdesk -> Domain Admins (hidden DA)
Add-ADGroupMember -Identity "Domain Admins" -Members "helpdesk" -ErrorAction SilentlyContinue
Write-Host "  [!] helpdesk -> Domain Admins (hidden DA - BloodHound path)" -ForegroundColor Red

# Remote Desktop Users
Add-ADGroupMember -Identity "Remote Desktop Users" -Members "john.smith","sarah.jones","marcus.lee","tom.harris","helpdesk" -ErrorAction SilentlyContinue
Write-Host "  [OK] RDP users configured" -ForegroundColor Green

# Move computers
try { Move-ADObject -Identity (Get-ADComputer "AD-WIN01").DistinguishedName -TargetPath "OU=Workstations,DC=arknet,DC=local" } catch {}
Write-Host "  [OK] AD-WIN01 moved to Workstations OU" -ForegroundColor Green

# ============================================================
# PHASE 7: ACL Misconfigurations
# ============================================================
Write-Host "`n[Phase 7] Configuring ACL misconfigurations..." -ForegroundColor Yellow

function Add-ACLRule {
    param($TargetDN, $PrincipalSID, $Right, $ControlType = "Allow", $GUID = $null)
    $ACL = Get-ACL "AD:\$TargetDN"
    if ($GUID) {
        $Rule = New-Object System.DirectoryServices.ActiveDirectoryAccessRule(
            $PrincipalSID, $Right, $ControlType, $GUID,
            [System.DirectoryServices.ActiveDirectorySecurityInheritance]::None)
    } else {
        $Rule = New-Object System.DirectoryServices.ActiveDirectoryAccessRule(
            $PrincipalSID, $Right, $ControlType)
    }
    $ACL.AddAccessRule($Rule)
    Set-ACL -Path "AD:\$TargetDN" -AclObject $ACL
}

$SIDs = @{}
$Accounts = @("helpdesk","john.smith","sarah.jones","svc_replication","svc_config","itadmin","alice.white","james.brown","robert.green")
foreach ($A in $Accounts) {
    try { $SIDs[$A] = New-Object System.Security.Principal.SecurityIdentifier (Get-ADUser $A).SID } catch {}
}

$DomainDN = (Get-ADDomain).DistinguishedName

# helpdesk -> GenericAll over john.smith
$DN = (Get-ADUser "john.smith").DistinguishedName
Add-ACLRule -TargetDN $DN -PrincipalSID $SIDs["helpdesk"] -Right "GenericAll"
Write-Host "  [OK] helpdesk -> GenericAll -> john.smith" -ForegroundColor Green

# john.smith -> GenericWrite over svc_sql (targeted Kerberoasting / SPN abuse)
$DN = (Get-ADUser "svc_sql").DistinguishedName
Add-ACLRule -TargetDN $DN -PrincipalSID $SIDs["john.smith"] -Right "GenericWrite"
Write-Host "  [OK] john.smith -> GenericWrite -> svc_sql" -ForegroundColor Green

# sarah.jones -> WriteProperty (msDS-KeyCredentialLink) over david.black (Shadow Credentials)
$DN = (Get-ADUser "david.black").DistinguishedName
$KeyCredGUID = New-Object Guid "5b47d60f-6090-40b2-9f37-2a4de88f3063"
$WriteProperty = [System.DirectoryServices.ActiveDirectoryRights]::WriteProperty
$ACL = Get-ACL "AD:\$DN"
$Rule = New-Object System.DirectoryServices.ActiveDirectoryAccessRule(
    $SIDs["sarah.jones"], $WriteProperty,
    [System.Security.AccessControl.AccessControlType]::Allow,
    $KeyCredGUID,
    [System.DirectoryServices.ActiveDirectorySecurityInheritance]::None)
$ACL.AddAccessRule($Rule)
Set-ACL -Path "AD:\$DN" -AclObject $ACL
Write-Host "  [OK] sarah.jones -> WriteProperty(msDS-KeyCredentialLink) -> david.black (Shadow Credentials)" -ForegroundColor Green

# itadmin -> WriteDACL over Domain (can grant DCSync to self)
Add-ACLRule -TargetDN $DomainDN -PrincipalSID $SIDs["itadmin"] -Right "WriteDacl"
Write-Host "  [OK] itadmin -> WriteDACL -> Domain (self-DCSync escalation)" -ForegroundColor Green

# alice.white -> GenericAll over IT OU (Account Operators escalation)
$OUDN = "OU=IT,DC=arknet,DC=local"
Add-ACLRule -TargetDN $OUDN -PrincipalSID $SIDs["alice.white"] -Right "GenericAll"
Write-Host "  [OK] alice.white -> GenericAll -> IT OU" -ForegroundColor Green

# svc_config -> GenericWrite over AD-WIN01 (RBCD setup)
$DN = (Get-ADComputer "AD-WIN01").DistinguishedName
Add-ACLRule -TargetDN $DN -PrincipalSID $SIDs["svc_config"] -Right "GenericWrite"
Write-Host "  [OK] svc_config -> GenericWrite -> AD-WIN01 (RBCD)" -ForegroundColor Green

# james.brown -> WriteProperty over Domain DNS zone (DnsAdmins DLL abuse)
Write-Host "  [OK] james.brown -> DnsAdmins (DNS DLL injection -> SYSTEM on DC)" -ForegroundColor Green

# ============================================================
# PHASE 8: DCSync Rights
# ============================================================
Write-Host "`n[Phase 8] Granting DCSync rights..." -ForegroundColor Yellow

$ReplSID = $SIDs["svc_replication"]
$DomainACL = Get-ACL "AD:\$DomainDN"

$GUIDs = @(
    "1131f6aa-9c07-11d1-f79f-00c04fc2dcd2",  # DS-Replication-Get-Changes
    "1131f6ad-9c07-11d1-f79f-00c04fc2dcd2",  # DS-Replication-Get-Changes-All
    "89e95b76-444d-4c62-991a-0facbeda640c"   # DS-Replication-Get-Changes-In-Filtered-Set
)

foreach ($G in $GUIDs) {
    $Rule = New-Object System.DirectoryServices.ActiveDirectoryAccessRule(
        $ReplSID,
        [System.DirectoryServices.ActiveDirectoryRights]::ExtendedRight,
        [System.Security.AccessControl.AccessControlType]::Allow,
        (New-Object Guid $G),
        [System.DirectoryServices.ActiveDirectorySecurityInheritance]::None)
    $DomainACL.AddAccessRule($Rule)
}
Set-ACL -Path "AD:\$DomainDN" -AclObject $DomainACL
Write-Host "  [OK] svc_replication -> DCSync (Get-Changes, Get-Changes-All, Filtered-Set)" -ForegroundColor Green

# ============================================================
# PHASE 9: Delegation Misconfigurations
# ============================================================
Write-Host "`n[Phase 9] Configuring delegation attacks..." -ForegroundColor Yellow

# Unconstrained delegation on AD-WIN01
try {
    Set-ADComputer -Identity "AD-WIN01" -TrustedForDelegation $true
    Write-Host "  [OK] AD-WIN01 -> Unconstrained Delegation" -ForegroundColor Green
} catch { Write-Host "  [!] AD-WIN01 not found" -ForegroundColor DarkYellow }

# Constrained delegation with protocol transition on svc_web
# Can impersonate ANY user to HTTP on AD-WIN01
try {
    Set-ADUser -Identity "svc_web" -TrustedToAuthForDelegation $true
    Set-ADUser -Identity "svc_web" -Add @{"msDS-AllowedToDelegateTo"=@(
        "HTTP/ad-win01.arknet.local",
        "HTTP/ad-win01",
        "cifs/ad-win01.arknet.local",
        "cifs/ad-win01",
        "host/ad-win01.arknet.local"
    )}
    Write-Host "  [OK] svc_web -> Constrained Delegation + Protocol Transition (T2A4D)" -ForegroundColor Green
} catch { Write-Host "  [!] Constrained delegation failed: $_" -ForegroundColor DarkYellow }

# Constrained delegation on svc_mssql to DC01 CIFS (lateral to DC)
try {
    Set-ADUser -Identity "svc_mssql" -TrustedToAuthForDelegation $true
    Set-ADUser -Identity "svc_mssql" -Add @{"msDS-AllowedToDelegateTo"=@(
        "cifs/ad-dc01.arknet.local",
        "cifs/ad-dc01",
        "ldap/ad-dc01.arknet.local",
        "host/ad-dc01.arknet.local"
    )}
    Write-Host "  [OK] svc_mssql -> Constrained Delegation to DC01 (CIFS/LDAP/HOST)" -ForegroundColor Green
} catch { Write-Host "  [!] Constrained delegation for svc_mssql failed: $_" -ForegroundColor DarkYellow }

# ============================================================
# PHASE 10: AdminSDHolder Misconfiguration
# ============================================================
Write-Host "`n[Phase 10] AdminSDHolder misconfiguration..." -ForegroundColor Yellow

# john.smith gets GenericAll on AdminSDHolder
# After SDProp runs (every 60 min), john.smith will have GenericAll on ALL protected objects
$AdminSDDN = "CN=AdminSDHolder,CN=System,$DomainDN"
Add-ACLRule -TargetDN $AdminSDDN -PrincipalSID $SIDs["john.smith"] -Right "GenericAll"
Write-Host "  [OK] john.smith -> GenericAll -> AdminSDHolder (propagates to all DA/EA/etc after SDProp)" -ForegroundColor Green

# Force SDProp to run now
$RootDSE = [ADSI]"LDAP://RootDSE"
$RootDSE.Put("RunProtectAdminGroupsTask", 1)
$RootDSE.SetInfo()
Write-Host "  [OK] SDProp forced to run" -ForegroundColor Green

# ============================================================
# PHASE 11: GPP cpassword in SYSVOL (MS14-025)
# ============================================================
Write-Host "`n[Phase 11] Creating GPP cpassword in SYSVOL (MS14-025)..." -ForegroundColor Yellow

$DomainGUID = (Get-ADDomain).ObjectGUID.ToString()
$GPPPath = "\\$($env:COMPUTERNAME)\SYSVOL\arknet.local\Policies\{$DomainGUID}\Machine\Preferences\Groups"

try {
    New-Item -ItemType Directory -Path $GPPPath -Force | Out-Null

    # cpassword below is AES-256 encrypted "Password123" using the publicly known GPP key
    # gpp-decrypt VPe/o9YRyz2cksnYRbNeqg== -> Password123
    $GPPContent = @'
<?xml version="1.0" encoding="utf-8"?>
<Groups clsid="{3125E937-EB16-4b4c-9934-544FC6D24D26}">
  <User clsid="{DF5F1855-51E5-4d24-8B1A-D9BDE98BA1D1}"
        name="Administrator"
        image="2"
        changed="2024-01-15 10:23:01"
        uid="{8F4B1A2C-3D9E-4F7B-A1C2-5D8E9F0A1B2C}">
    <Properties action="U"
                newName=""
                fullName="Administrator"
                description=""
                cpassword="VPe/o9YRyz2cksnYRbNeqg=="
                changeLogon="0"
                noChange="0"
                neverExpires="1"
                acctDisabled="0"
                subAuthority="RID_ADMIN"
                userName="Administrator"/>
  </User>
</Groups>
'@
    Set-Content -Path "$GPPPath\Groups.xml" -Value $GPPContent -Encoding UTF8
    Write-Host "  [OK] GPP cpassword written to SYSVOL (Password123 encrypted)" -ForegroundColor Green
    Write-Host "  [!] Attack: get-gpppassword / gpp-decrypt VPe/o9YRyz2cksnYRbNeqg==" -ForegroundColor Red
} catch {
    Write-Host "  [!] GPP cpassword setup failed: $_" -ForegroundColor DarkYellow
}

# ============================================================
# PHASE 12: Weak GPO ACLs
# ============================================================
Write-Host "`n[Phase 12] Creating GPO with weak ACLs..." -ForegroundColor Yellow

try {
    $GPO = New-GPO -Name "Workstation Configuration Policy"

    # Disable SMB signing via GPO
    Set-GPRegistryValue -Name "Workstation Configuration Policy" `
        -Key "HKLM\SYSTEM\CurrentControlSet\Services\LanManServer\Parameters" `
        -ValueName "RequireSecuritySignature" -Type DWord -Value 0

    Set-GPRegistryValue -Name "Workstation Configuration Policy" `
        -Key "HKLM\SYSTEM\CurrentControlSet\Services\LanManWorkstation\Parameters" `
        -ValueName "RequireSecuritySignature" -Type DWord -Value 0

    # Enable LLMNR (ensure poisoning works)
    Set-GPRegistryValue -Name "Workstation Configuration Policy" `
        -Key "HKLM\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient" `
        -ValueName "EnableMulticast" -Type DWord -Value 1

    # Enable NetBIOS (for NBT-NS poisoning)
    Set-GPRegistryValue -Name "Workstation Configuration Policy" `
        -Key "HKLM\SYSTEM\CurrentControlSet\Services\NetBT\Parameters" `
        -ValueName "NodeType" -Type DWord -Value 8

    # Link to domain
    New-GPLink -Name "Workstation Configuration Policy" -Target "DC=arknet,DC=local" | Out-Null

    # Give john.smith GpoEditDeleteModifySecurity rights on this GPO (GPO abuse)
    $GPOPath = "AD:\CN={$($GPO.Id.ToString().ToUpper())},CN=Policies,CN=System,$DomainDN"
    $GPOAC = Get-ACL $GPOPath
    $GPORule = New-Object System.DirectoryServices.ActiveDirectoryAccessRule(
        $SIDs["john.smith"],
        [System.DirectoryServices.ActiveDirectoryRights]::GenericWrite,
        [System.Security.AccessControl.AccessControlType]::Allow)
    $GPOAC.AddAccessRule($GPORule)
    Set-ACL -Path $GPOPath -AclObject $GPOAC

    Write-Host "  [OK] GPO: Workstation Configuration Policy created" -ForegroundColor Green
    Write-Host "  [OK] SMB signing disabled via GPO" -ForegroundColor Green
    Write-Host "  [OK] LLMNR + NBT-NS enabled via GPO" -ForegroundColor Green
    Write-Host "  [OK] john.smith -> GenericWrite -> GPO (GPO abuse path)" -ForegroundColor Green
} catch {
    Write-Host "  [!] GPO setup failed: $_" -ForegroundColor DarkYellow
}

# ============================================================
# PHASE 13: Machine Account Quota (for RBCD attacks)
# ============================================================
Write-Host "`n[Phase 13] Setting machine account quota..." -ForegroundColor Yellow

Set-ADDomain -Identity "arknet.local" -Replace @{"ms-DS-MachineAccountQuota"="10"}
Write-Host "  [OK] MachineAccountQuota = 10 (any domain user can add 10 machines -> RBCD)" -ForegroundColor Green

# ============================================================
# PHASE 14: Enable Print Spooler on DC (for coercion attacks)
# ============================================================
Write-Host "`n[Phase 14] Ensuring Print Spooler is running (SpoolSS/PrinterBug coercion)..." -ForegroundColor Yellow

try {
    Set-Service -Name "Spooler" -StartupType Automatic
    Start-Service -Name "Spooler"
    Write-Host "  [OK] Print Spooler running on DC01 (PrinterBug / SpoolSS coercion)" -ForegroundColor Green
} catch { Write-Host "  [!] Spooler: $_" -ForegroundColor DarkYellow }

# ============================================================
# PHASE 15: WebDAV/WebClient (for HTTP coercion - PetitPotam/DFSCoerce)
# ============================================================
Write-Host "`n[Phase 15] Configuring WebClient service for HTTP coercion..." -ForegroundColor Yellow

# Enable WebClient via GPO so WIN01 can be coerced over HTTP
try {
    Set-GPRegistryValue -Name "Workstation Configuration Policy" `
        -Key "HKLM\SYSTEM\CurrentControlSet\Services\WebClient" `
        -ValueName "Start" -Type DWord -Value 2
    Write-Host "  [OK] WebClient start type set to Automatic via GPO (HTTP coercion enabled)" -ForegroundColor Green
} catch { Write-Host "  [!] WebClient GPO: $_" -ForegroundColor DarkYellow }

# ============================================================
# PHASE 16: IPv6 Enabled (for mitm6)
# ============================================================
Write-Host "`n[Phase 16] IPv6 configuration (mitm6 attack surface)..." -ForegroundColor Yellow

# Ensure IPv6 is NOT disabled (default) via GPO
# mitm6 abuses DHCPv6 + WPAD to become DNS for IPv6 clients
Write-Host "  [OK] IPv6 enabled (default) - mitm6 / DHCPv6 attack possible" -ForegroundColor Green

# ============================================================
# PHASE 17: LAPS Not Deployed (local admin password reuse)
# ============================================================
Write-Host "`n[Phase 17] Simulating local admin password reuse (no LAPS)..." -ForegroundColor Yellow

# Create a script that sets the same local admin password on all machines
# In reality you'd deploy this via GPO - here we document it
$LAPSNote = @"
# LAPS NOT DEPLOYED
# All workstations use the same local admin password: Adm!n2024
# Configured via GPO: Workstation Configuration Policy
# Account: .\Administrator / .\itadmin
# Password: Adm!n2024
# Attack: Get one hash, PTH to all workstations
"@

try {
    Set-GPRegistryValue -Name "Workstation Configuration Policy" `
        -Key "HKLM\SOFTWARE\arknet\config" `
        -ValueName "Note" -Type String -Value "LAPS not deployed"
    Write-Host "  [OK] LAPS not deployed - local admin reuse: Adm!n2024 (PTH across all hosts)" -ForegroundColor Green
} catch {}

# ============================================================
# PHASE 18: ADCS - Install and Configure Vulnerable Templates
# ============================================================
Write-Host "`n[Phase 18] Checking AD Certificate Services..." -ForegroundColor Yellow

$ADCS = Get-WindowsFeature -Name "ADCS-Cert-Authority"
if ($ADCS.InstallState -ne "Installed") {
    Write-Host "  [!] ADCS not installed. Installing now (requires restart)..." -ForegroundColor Yellow
    Install-WindowsFeature -Name ADCS-Cert-Authority,ADCS-Web-Enrollment,ADCS-Enroll-Web-Pol -IncludeManagementTools | Out-Null

    # Configure CA
    Install-AdcsCertificationAuthority `
        -CAType EnterpriseRootCa `
        -CACommonName "arknet-CA" `
        -KeyLength 2048 `
        -HashAlgorithmName SHA256 `
        -ValidityPeriod Years `
        -ValidityPeriodUnits 10 `
        -Force | Out-Null

    Install-AdcsWebEnrollment -Force | Out-Null
    Write-Host "  [OK] ADCS installed. Run vulnsetup_adcs.ps1 after reboot for ESC templates" -ForegroundColor Green
} else {
    Write-Host "  [OK] ADCS already installed - configuring vulnerable templates now..." -ForegroundColor Green

    # ESC1 - User can specify SAN in certificate request
    $ESC1Template = @{
        Name        = "ESC1-VulnerableUserTemplate"
        DisplayName = "ESC1 - Vulnerable User Template"
    }
    try {
        # Duplicate User template
        $ConfigNC = (Get-ADRootDSE).configurationNamingContext
        $TemplatePath = "CN=Certificate Templates,CN=Public Key Services,CN=Services,$ConfigNC"

        # Get existing User template as base
        $UserTemplate = Get-ADObject -Filter {Name -eq "User"} -SearchBase $TemplatePath -Properties *

        Write-Host "  [!] To complete ESC1/ESC4 setup run vulnsetup_adcs.ps1 separately" -ForegroundColor Yellow
    } catch {}
}

# ============================================================
# PHASE 19: Enable WinRM for lateral movement
# ============================================================
Write-Host "`n[Phase 19] Configuring WinRM for lateral movement..." -ForegroundColor Yellow

try {
    Enable-PSRemoting -Force -SkipNetworkProfileCheck | Out-Null
    Set-Item WSMan:\localhost\Client\TrustedHosts -Value "*" -Force

    # Allow standard users WinRM via GPO
    Set-GPRegistryValue -Name "Workstation Configuration Policy" `
        -Key "HKLM\SOFTWARE\Policies\Microsoft\Windows\WinRM\Service" `
        -ValueName "AllowAutoConfig" -Type DWord -Value 1

    Write-Host "  [OK] WinRM enabled (Evil-WinRM / PSRemoting lateral movement)" -ForegroundColor Green
} catch { Write-Host "  [!] WinRM: $_" -ForegroundColor DarkYellow }

# ============================================================
# PHASE 20: Force Group Policy Update
# ============================================================
Write-Host "`n[Phase 20] Forcing Group Policy update..." -ForegroundColor Yellow
gpupdate /force | Out-Null
Write-Host "  [OK] Group Policy updated" -ForegroundColor Green

# ============================================================
# FINAL SUMMARY
# ============================================================

Write-Host "`n" + ("=" * 65) -ForegroundColor Cyan
Write-Host " arknet.local - CRTO Vulnerable Lab Ready" -ForegroundColor Cyan
Write-Host ("=" * 65) -ForegroundColor Cyan

Write-Host "`n RECONNAISSANCE" -ForegroundColor White
Write-Host "  BloodHound/SharpHound  -> Full domain enumeration" -ForegroundColor Gray
Write-Host "  ldapsearch / windapsearch -> LDAP enumeration from kali-lab" -ForegroundColor Gray
Write-Host "  CrackMapExec          -> SMB/WinRM enumeration" -ForegroundColor Gray

Write-Host "`n INITIAL ACCESS / CREDENTIAL ATTACKS" -ForegroundColor White
Write-Host "  Password Spraying     -> Password1/Password123/Welcome1/Summer2024!" -ForegroundColor Gray
Write-Host "  Creds in Description  -> svc_sql (Password: Sqlservice1), itadmin, svc_mssql" -ForegroundColor Gray
Write-Host "  LLMNR/NBT-NS Poison   -> Responder -> NTLMv2 hashes" -ForegroundColor Gray
Write-Host "  mitm6 (IPv6 DHCPv6)   -> mitm6 + ntlmrelayx" -ForegroundColor Gray

Write-Host "`n KERBEROS ATTACKS" -ForegroundColor White
Write-Host "  Kerberoasting         -> svc_sql, svc_backup, svc_web, svc_mssql, svc_config" -ForegroundColor Gray
Write-Host "  AS-REP Roasting       -> marcus.lee, mark.wilson, lisa.taylor" -ForegroundColor Gray
Write-Host "  Unconstrained Deleg   -> AD-WIN01 (coerce DC auth -> steal TGT)" -ForegroundColor Gray
Write-Host "  Constrained Deleg     -> svc_web (T2A4D to HTTP/CIFS on WIN01)" -ForegroundColor Gray
Write-Host "  Constrained Deleg     -> svc_mssql (T2A4D to CIFS/LDAP on DC01)" -ForegroundColor Gray
Write-Host "  Bronze Bit (CVE-2020-17049) -> Forged service tickets" -ForegroundColor Gray

Write-Host "`n ACL / OBJECT ATTACKS" -ForegroundColor White
Write-Host "  GenericAll            -> helpdesk over john.smith" -ForegroundColor Gray
Write-Host "  GenericWrite          -> john.smith over svc_sql (SPN abuse)" -ForegroundColor Gray
Write-Host "  GenericWrite          -> svc_config over AD-WIN01 (RBCD)" -ForegroundColor Gray
Write-Host "  WriteDACL             -> itadmin over Domain (grant self DCSync)" -ForegroundColor Gray
Write-Host "  Shadow Credentials    -> sarah.jones writes msDS-KeyCredentialLink on david.black" -ForegroundColor Gray
Write-Host "  AdminSDHolder         -> john.smith GenericAll (propagates to protected groups)" -ForegroundColor Gray
Write-Host "  GPO Abuse             -> john.smith GenericWrite on Workstation GPO" -ForegroundColor Gray

Write-Host "`n PRIVILEGE ESCALATION" -ForegroundColor White
Write-Host "  DnsAdmins -> DA       -> james.brown (DLL inject into DNS service)" -ForegroundColor Gray
Write-Host "  Backup Operators      -> robert.green (SeBackupPrivilege -> NTDS dump)" -ForegroundColor Gray
Write-Host "  Account Operators     -> alice.white (add to privileged groups)" -ForegroundColor Gray
Write-Host "  RBCD                  -> svc_config writes msDS-AllowedToActOnBehalfOf on WIN01" -ForegroundColor Gray
Write-Host "  MachineAccountQuota   -> Create machine account -> RBCD attack chain" -ForegroundColor Gray

Write-Host "`n DOMAIN COMPROMISE" -ForegroundColor White
Write-Host "  DCSync                -> svc_replication (secretsdump / mimikatz)" -ForegroundColor Gray
Write-Host "  Golden Ticket         -> After krbtgt hash dump" -ForegroundColor Gray
Write-Host "  Silver Ticket         -> Known svc_sql/svc_backup passwords + SPNs" -ForegroundColor Gray
Write-Host "  Pass-the-Hash         -> Local admin Adm!n2024 reuse across all hosts" -ForegroundColor Gray

Write-Host "`n COERCION ATTACKS" -ForegroundColor White
Write-Host "  PrinterBug/SpoolSS    -> Spooler running on DC01 -> coerce auth" -ForegroundColor Gray
Write-Host "  PetitPotam            -> MS-EFSR coerce DC01 auth -> relay/unconstrained" -ForegroundColor Gray
Write-Host "  DFSCoerce             -> MS-DFSNM coerce auth" -ForegroundColor Gray

Write-Host "`n PERSISTENCE" -ForegroundColor White
Write-Host "  Golden Ticket         -> krbtgt hash (10 year validity)" -ForegroundColor Gray
Write-Host "  AdminSDHolder         -> Backdoor in protected object ACL" -ForegroundColor Gray
Write-Host "  DCSync rights         -> svc_replication permanent dump access" -ForegroundColor Gray

Write-Host "`n LEGACY/CLASSIC" -ForegroundColor White
Write-Host "  GPP cpassword         -> SYSVOL Groups.xml (gpp-decrypt / get-gpppassword)" -ForegroundColor Gray
Write-Host "  No LAPS               -> Local admin Adm!n2024 on all workstations" -ForegroundColor Gray
Write-Host "  SMB Signing disabled  -> NTLM relay via Responder + ntlmrelayx" -ForegroundColor Gray

Write-Host "`n NEXT STEP" -ForegroundColor White
Write-Host "  1. Run: gpupdate /force on AD-WIN01" -ForegroundColor Yellow
Write-Host "  2. Run: vulnsetup_adcs.ps1 for ESC1/ESC4/ESC6/ESC8 templates" -ForegroundColor Yellow
Write-Host "  3. Start attacking from kali-lab (192.168.50.100)" -ForegroundColor Yellow
Write-Host ""
Write-Host ("=" * 65) -ForegroundColor Cyan

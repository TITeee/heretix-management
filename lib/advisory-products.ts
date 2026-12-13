export const FORTINET_PRODUCTS = [
  "FortiAnalyzer",
  "FortiAnalyzer-BigData",
  "FortiAnalyzer Cloud",
  "FortiAuthenticator",
  "FortiClientEMS",
  "FortiClientLinux",
  "FortiClientWindows",
  "FortiDeceptor",
  "FortiFone",
  "FortiMail",
  "FortiManager",
  "FortiManager Cloud",
  "FortiOS",
  "FortiPAM",
  "FortiPortal",
  "FortiProxy",
  "FortiRecorder",
  "FortiSandbox",
  "FortiSandbox Cloud",
  "FortiSASE",
  "FortiSIEM",
  "FortiSOAR Agent Communication Bridge",
  "FortiSOAR on-premise",
  "FortiSOAR PaaS",
  "FortiSRA",
  "FortiSwitchAXFixed",
  "FortiSwitchManager",
  "FortiVoice",
  "FortiWeb",
]

export const PALOALTO_PRODUCTS = [
  "PAN-OS",
  "Cortex XDR",
  "Cortex XSOAR",
  "CloudNGFW",
  "Prisma Access",
  "Prisma Cloud",
  "GlobalProtect App",
  "Panorama",
  "WildFire Appliance",
]

export const SOPHOS_PRODUCTS = [
  "Sophos Firewall",
  "Sophos UTM",
  "Sophos Central",
  "Sophos Endpoint",
  "Sophos Intercept X",
  "Sophos Mobile",
  "Sophos IPSEC Client",
  "Sophos Web Gateway",
  "Sophos Email Gateway",
]

export const SPLUNK_PRODUCTS = [
  "Splunk Enterprise",
  "Splunk Cloud Platform",
  "Splunk Secure Gateway",
  "Splunk Universal Forwarder",
  "Splunk AI Toolkit",
  "Splunk Enterprise Security",
  "Splunk SOAR",
  "Splunk App for Lookup File Editing",
]

export const CISCO_PRODUCTS = [
  "IOS XE",
  "IOS",
  "NX-OS",
  "ASA",
  "FTD (Firepower Threat Defense)",
  "Firepower Management Center",
  "ISE (Identity Services Engine)",
  "AnyConnect Secure Mobility Client",
  "Webex",
  "Unified Communications Manager",
]

export const SONICWALL_PRODUCTS = [
  "SonicOS",
  "SonicOS Gen7 Platform - TZ/NSa/NSsp/NSv",
  "SonicOS Gen6 Platform - TZ/NSa/SM/NSv",
  "Secure Mobile Access (SMA) 100 Series",
  "Secure Mobile Access (SMA) 1000 Series",
  "Global Management System (GMS)",
  "Network Security Manager",
  "Capture Client",
  "Email Security Appliances",
  "Cloud App Security",
]

// Matched against AdvisoryAffectedProduct.product by exact string (searchAdvisory()
// in heretix-api has no aliasing), so these have to track Broadcom's current advisory
// page wording, not just what the product is commonly called. Confirmed against live
// data: Broadcom's page now writes out the full "VMware ..." form for these four,
// where it used to use the bare product name.
export const BROADCOM_PRODUCTS = [
  "VMware vSphere ESXi",
  "VMware vCenter Server",
  "VMware Cloud Foundation",
  "VMware NSX",
  "Workstation",
  "VMware Fusion",
  "VMware Tools",
  "VMware Aria Operations",
  "Horizon Client for Windows",
  "VMware Cloud Director",
]

export const APACHE_PRODUCTS = ["httpd"]
export const NGINX_PRODUCTS = ["nginx"]
export const TOMCAT_PRODUCTS = ["tomcat"]
export const ZABBIX_PRODUCTS = ["zabbix"]

// Matched by heretix-api against Oracle's product names: exactly, or by prefix for the
// families in its ORACLE_PRODUCT_PREFIXES (Database, APEX, PeopleSoft, ...), whose
// products Oracle splits into many names.
export const ORACLE_CPU_PRODUCTS = [
  "Database",
  "Java SE",
  "MySQL Server",
  "WebLogic Server",
  "APEX",
  "Fusion Middleware",
  "GoldenGate",
  "HTTP Server",
  "VM VirtualBox",
  "Solaris",
  "E-Business Suite",
  "PeopleSoft",
  "Siebel CRM",
  "Communications",
  "Financial Services",
]

// Matched against AdvisoryAffectedProduct.product by exact string, copied
// verbatim from Check Point's own securityAdvisories API response
// (checkpoint-fetcher.ts's product.name) rather than the marketing names —
// e.g. "Mobile Access / SSL VPN" carries the slash-and-spaces exactly as
// Check Point writes it.
//
// "Security Gateway" and "Security Management" are each one entry here even
// though Check Point's feed spells them several ways across advisories/years
// (dropped "Quantum" prefix, singular/plural) — heretix-api aliases all those
// spellings together (product-aliases.ts), same as this file already does for
// "VMware vCenter Server" and "Sophos Intercept X" above, so only the
// canonical name needs to appear in the dropdown. "Multi-Domain Security
// Management" is a genuinely separate product line, not a spelling of
// "Security Management", and stays its own entry.
export const CHECKPOINT_PRODUCTS = [
  "CloudGuard Network",
  "CloudGuard Network for AWS",
  "CloudGuard Network for Azure",
  "ClusterXL",
  "HTTPS Inspection",
  "Identity Awareness",
  "Mobile Access",
  "Mobile Access / SSL VPN",
  "Multi-Domain Security Management",
  "Quantum Appliances",
  "Quantum Maestro",
  "Quantum Scalable Chassis",
  "Quantum Smart-1",
  "Quantum Spark Appliances",
  "Remote Access VPN",
  "Security Gateway",
  "Security Management",
  "Site-to-Site VPN",
  "SSL Network Extender",
]

// Matched against AdvisoryAffectedProduct.product by exact string. Ivanti's
// advisories are stored without the vendor prefix ("Connect Secure", not "Ivanti
// Connect Secure"; see productName() in heretix-api's ivanti-fetcher.ts), so these
// are the names as stored. heretix-api aliases the other spellings of each (the
// Pulse names for Connect Secure and Policy Secure, "EPMM", NVD's connect_secure),
// so only the canonical name appears here, same as for Check Point above.
export const IVANTI_PRODUCTS = [
  "Connect Secure",
  "Policy Secure",
  "Endpoint Manager Mobile",
  "Endpoint Manager",
  "Sentry",
  "Neurons for ZTA gateways",
  "Neurons for Secure Access",
  "Neurons for ITSM",
  "Secure Access Client",
  "Virtual Traffic Manager",
  "Avalanche",
  "Cloud Services Appliance",
  "Workspace Control",
  "Application Control",
  "Security Controls",
  "Desktop and Server Management",
  "Performance Manager",
  "Xtraction",
  "Velocity License Server",
]

// Matched against AdvisoryAffectedProduct.product by exact string. NetScaler
// (formerly Citrix ADC / Gateway) bulletins are stored under the NetScaler names
// and the vendor key "citrix"; see productNames() in heretix-api's
// citrix-fetcher.ts. heretix-api aliases the other spellings (Citrix ADC, Citrix
// Gateway, NetScaler ADM, NVD's netscaler_gateway), so only the stored name
// appears here. The FIPS / NDcPP builds have their own numbering and are a
// product of their own: search them under "NetScaler ADC FIPS and NDcPP", not
// "NetScaler ADC".
export const CITRIX_PRODUCTS = [
  "NetScaler ADC",
  "NetScaler Gateway",
  "NetScaler ADC FIPS and NDcPP",
  "NetScaler Console",
  "NetScaler Agent",
  "NetScaler SDX (SVM)",
]

// Matched against AdvisoryAffectedProduct.product by exact string: the product
// names of Microsoft's Security Update Guide (MSRC), as heretix-api's
// msrc-fetcher.ts stores them. A Server Core installation is a product of its
// own there, with its own fixes, so each release is listed twice. The version to
// enter is the full OS build, including the update build revision
// ("10.0.20348.5761"), which each monthly cumulative update raises; heretix-cli
// reads it from the registry and reports the same name.
//
// Also the .NET Framework per release and Windows Server (versioned by the highest file
// version of its runtime), Exchange Server (by its build) and the SQL Server database engine
// (by the build of an instance). Only the releases in use on
// a supported server are listed, not every product heretix-api holds: the older 4.x
// releases (4.6.2 to 4.7.2) exist only on Server 2016 and 2019.
export const MICROSOFT_PRODUCTS = [
  "Windows Server 2025",
  "Windows Server 2025 (Server Core installation)",
  "Windows Server 2022",
  "Windows Server 2022 (Server Core installation)",
  "Windows Server 2019",
  "Windows Server 2019 (Server Core installation)",
  "Windows Server 2016",
  "Windows Server 2016 (Server Core installation)",
  "Microsoft Exchange Server",
  "Microsoft SQL Server",
  "Microsoft .NET Framework 4.8.1 on Windows Server 2025",
  "Microsoft .NET Framework 4.8.1 on Windows Server 2022",
  "Microsoft .NET Framework 4.8 on Windows Server 2022",
  "Microsoft .NET Framework 4.8 on Windows Server 2019",
  "Microsoft .NET Framework 4.8 on Windows Server 2016",
  "Microsoft .NET Framework 3.5 on Windows Server 2025",
  "Microsoft .NET Framework 3.5 on Windows Server 2022",
  "Microsoft .NET Framework 3.5 on Windows Server 2019",
  "Microsoft .NET Framework 3.5 on Windows Server 2016",
]

export type AdvisoryVendor =
  | "fortinet"
  | "paloalto"
  | "sophos"
  | "oracle"
  | "splunk"
  | "cisco"
  | "sonicwall"
  | "broadcom"
  | "checkpoint"
  | "ivanti"
  | "citrix"
  | "microsoft"
  | "apache"
  | "nginx"
  | "tomcat"
  | "zabbix"

// Red Hat / Oracle Linux are intentionally excluded: they're OS-distro ecosystems
// (selected via the General tab's ecosystem dropdown, e.g. "Red Hat:9"), matched
// by RPM version comparison against the distro-specific advisory feed — not by
// free-text product name like the vendors below. Routing them through this
// product-search UI would bypass that RPM-aware matching.
export const ADVISORY_VENDORS: { value: AdvisoryVendor; label: string }[] = [
  { value: "fortinet", label: "Fortinet" },
  { value: "paloalto", label: "Palo Alto Networks" },
  { value: "cisco", label: "Cisco" },
  { value: "sophos", label: "Sophos" },
  { value: "sonicwall", label: "SonicWall" },
  { value: "broadcom", label: "Broadcom/VMware" },
  { value: "checkpoint", label: "Check Point" },
  { value: "ivanti", label: "Ivanti" },
  { value: "citrix", label: "NetScaler" },
  { value: "microsoft", label: "Microsoft" },
  { value: "oracle", label: "Oracle" },
  { value: "splunk", label: "Splunk" },
  { value: "apache", label: "Apache HTTP Server" },
  { value: "nginx", label: "Nginx" },
  { value: "tomcat", label: "Apache Tomcat" },
  { value: "zabbix", label: "Zabbix" },
]

export function getProductsByVendor(vendor: AdvisoryVendor): string[] {
  if (vendor === "paloalto") return PALOALTO_PRODUCTS
  if (vendor === "sophos") return SOPHOS_PRODUCTS
  if (vendor === "oracle") return ORACLE_CPU_PRODUCTS
  if (vendor === "splunk") return SPLUNK_PRODUCTS
  if (vendor === "cisco") return CISCO_PRODUCTS
  if (vendor === "sonicwall") return SONICWALL_PRODUCTS
  if (vendor === "broadcom") return BROADCOM_PRODUCTS
  if (vendor === "checkpoint") return CHECKPOINT_PRODUCTS
  if (vendor === "ivanti") return IVANTI_PRODUCTS
  if (vendor === "citrix") return CITRIX_PRODUCTS
  if (vendor === "microsoft") return MICROSOFT_PRODUCTS
  if (vendor === "apache") return APACHE_PRODUCTS
  if (vendor === "nginx") return NGINX_PRODUCTS
  if (vendor === "tomcat") return TOMCAT_PRODUCTS
  if (vendor === "zabbix") return ZABBIX_PRODUCTS
  return FORTINET_PRODUCTS
}

/**
 * A product name shortened for the closed select, where a long name would push the version
 * and the Search button onto a second row. Only the display: the list and the search keep
 * the exact name. "Microsoft .NET Framework 4.8.1 on Windows Server 2025" reads
 * ".NET Framework 4.8.1 on Server 2025", "Windows Server 2022 (Server Core installation)"
 * reads "Windows Server 2022 (Server Core)".
 */
export function shortProductLabel(product: string): string {
  return product
    .replace(/^Microsoft (?=\.NET Framework)/, "")
    .replace(" on Windows Server ", " on Server ")
    .replace("(Server Core installation)", "(Server Core)")
    .replace(/^Microsoft (?=Exchange Server$)/, "")
}

/**
 * What a vendor's version looks like, for the version input, when it isn't
 * the usual dotted release number: a Windows Server version is the full OS
 * build, whose last number each monthly update raises and which only some
 * tools show. For Microsoft it depends on the product: the .NET Framework is the
 * highest file version of its runtime, Exchange Server the build of ExSetup.exe, SQL Server
 * the build of an instance.
 * null for the other vendors.
 */
export function advisoryVersionHint(vendor: AdvisoryVendor, product?: string): { example: string; help: string } | null {
  if (vendor === "microsoft") {
    if (product?.startsWith("Microsoft .NET Framework")) {
      return {
        example: product.includes(" 3.5 ") ? "2.0.50727.9192" : "4.8.9366.0",
        help: "The highest file version of the runtime's DLLs (heretix-cli reports it): in %WINDIR%\\Microsoft.NET\\Framework64, v4.0.30319 for 4.x and v2.0.50727 for 3.5.",
      }
    }
    if (product === "Microsoft SQL Server") {
      return {
        example: "16.0.4335.5",
        help: "The full build of the instance (SELECT SERVERPROPERTY('ProductVersion') in SQL Server, or PatchLevel in the instance's Setup registry key). Its third number tells the security-only track (GDR) from the cumulative updates.",
      }
    }
    if (product === "Microsoft Exchange Server") {
      return {
        example: "15.2.1544.25",
        help: "The build of ExSetup.exe in the Exchange Bin folder (not the Exchange Admin Center version, which can lag behind an update). Its third number is the cumulative update.",
      }
    }
    return { example: "10.0.20348.5761", help: "The full OS build, including the last number: run cmd /c ver on the server." }
  }
  return null
}

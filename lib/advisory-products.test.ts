import { describe, it, expect } from "vitest"
import {
  getProductsByVendor,
  advisoryVersionHint,
  shortProductLabel,
  ADVISORY_VENDORS,
  FORTINET_PRODUCTS,
  PALOALTO_PRODUCTS,
  SOPHOS_PRODUCTS,
  SPLUNK_PRODUCTS,
  CISCO_PRODUCTS,
  SONICWALL_PRODUCTS,
  BROADCOM_PRODUCTS,
  CHECKPOINT_PRODUCTS,
  IVANTI_PRODUCTS,
  CITRIX_PRODUCTS,
  MICROSOFT_PRODUCTS,
  APACHE_PRODUCTS,
  NGINX_PRODUCTS,
  TOMCAT_PRODUCTS,
  ZABBIX_PRODUCTS,
  ORACLE_CPU_PRODUCTS,
} from "./advisory-products"

describe("getProductsByVendor", () => {
  it.each([
    ["fortinet", FORTINET_PRODUCTS],
    ["paloalto", PALOALTO_PRODUCTS],
    ["sophos", SOPHOS_PRODUCTS],
    ["oracle", ORACLE_CPU_PRODUCTS],
    ["splunk", SPLUNK_PRODUCTS],
    ["cisco", CISCO_PRODUCTS],
    ["sonicwall", SONICWALL_PRODUCTS],
    ["broadcom", BROADCOM_PRODUCTS],
    ["checkpoint", CHECKPOINT_PRODUCTS],
    ["ivanti", IVANTI_PRODUCTS],
    ["citrix", CITRIX_PRODUCTS],
    ["microsoft", MICROSOFT_PRODUCTS],
    ["apache", APACHE_PRODUCTS],
    ["nginx", NGINX_PRODUCTS],
    ["tomcat", TOMCAT_PRODUCTS],
    ["zabbix", ZABBIX_PRODUCTS],
  ] as const)("returns the %s product list", (vendor, expected) => {
    expect(getProductsByVendor(vendor)).toBe(expected)
  })

  it("every vendor listed in ADVISORY_VENDORS dispatches to its own product list, not Fortinet's by accidental fallthrough", () => {
    for (const { value } of ADVISORY_VENDORS) {
      if (value === "fortinet") continue
      expect(getProductsByVendor(value)).not.toBe(FORTINET_PRODUCTS)
    }
  })
})

describe("Ivanti", () => {
  it("is offered as a vendor, labelled Ivanti", () => {
    expect(ADVISORY_VENDORS).toContainEqual({ value: "ivanti", label: "Ivanti" })
  })

  it("lists the products as heretix-api stores them: without the vendor prefix, each once", () => {
    // heretix-api matches the product by exact string and stores "Connect Secure",
    // not "Ivanti Connect Secure"; a prefixed name here would find nothing.
    for (const name of IVANTI_PRODUCTS) expect(name).not.toMatch(/^Ivanti\b/)
    expect(new Set(IVANTI_PRODUCTS).size).toBe(IVANTI_PRODUCTS.length)
  })

  it("offers the products Ivanti's own advisories are most about, Connect Secure first (the default pick)", () => {
    expect(IVANTI_PRODUCTS[0]).toBe("Connect Secure")
    for (const name of ["Policy Secure", "Endpoint Manager Mobile", "Endpoint Manager", "Sentry"]) {
      expect(IVANTI_PRODUCTS).toContain(name)
    }
  })

  it("keeps the Pulse names out: heretix-api aliases them to Connect Secure and Policy Secure", () => {
    expect(IVANTI_PRODUCTS.some((p) => /^Pulse\b/.test(p))).toBe(false)
  })
})

describe("NetScaler", () => {
  it("is offered as a vendor, labelled NetScaler", () => {
    expect(ADVISORY_VENDORS).toContainEqual({ value: "citrix", label: "NetScaler" })
  })

  it("lists the products as heretix-api stores them, each once, NetScaler ADC first (the default pick)", () => {
    expect(CITRIX_PRODUCTS[0]).toBe("NetScaler ADC")
    expect(new Set(CITRIX_PRODUCTS).size).toBe(CITRIX_PRODUCTS.length)
    for (const name of CITRIX_PRODUCTS) expect(name).toMatch(/^NetScaler /)
  })

  it("keeps the FIPS / NDcPP builds a product of their own, and the old Citrix names out", () => {
    expect(CITRIX_PRODUCTS).toContain("NetScaler ADC FIPS and NDcPP")
    expect(CITRIX_PRODUCTS.some((p) => /^Citrix/.test(p))).toBe(false)
  })
})

describe("Microsoft", () => {
  it("is offered as a vendor, labelled Microsoft", () => {
    expect(ADVISORY_VENDORS).toContainEqual({ value: "microsoft", label: "Microsoft" })
  })

  it("lists each supported release and its Server Core installation by MSRC's exact names, newest first", () => {
    // heretix-api matches the product by exact string; heretix-cli reports the same names.
    expect(MICROSOFT_PRODUCTS[0]).toBe("Windows Server 2025")
    for (const year of ["2016", "2019", "2022", "2025"]) {
      expect(MICROSOFT_PRODUCTS).toContain(`Windows Server ${year}`)
      expect(MICROSOFT_PRODUCTS).toContain(`Windows Server ${year} (Server Core installation)`)
    }
    expect(new Set(MICROSOFT_PRODUCTS).size).toBe(MICROSOFT_PRODUCTS.length)
  })

  it("also lists Exchange Server and the .NET Framework per release and server, by heretix-api's names", () => {
    expect(MICROSOFT_PRODUCTS).toContain("Microsoft Exchange Server")
    expect(MICROSOFT_PRODUCTS).toContain("Microsoft SQL Server")
    expect(MICROSOFT_PRODUCTS).toContain("Microsoft .NET Framework 4.8.1 on Windows Server 2025")
    expect(MICROSOFT_PRODUCTS).toContain("Microsoft .NET Framework 3.5 on Windows Server 2016")
    // Every .NET entry is one heretix-api stores: 4.8.1 exists from Server 2022, the older 4.x on 2016 and 2019 only.
    expect(MICROSOFT_PRODUCTS).not.toContain("Microsoft .NET Framework 4.8.1 on Windows Server 2019")
  })
})

describe("shortProductLabel", () => {
  it("shortens a long Microsoft name for the closed select and leaves the others alone", () => {
    expect(shortProductLabel("Microsoft .NET Framework 4.8.1 on Windows Server 2025")).toBe(".NET Framework 4.8.1 on Server 2025")
    expect(shortProductLabel("Windows Server 2022 (Server Core installation)")).toBe("Windows Server 2022 (Server Core)")
    expect(shortProductLabel("Microsoft Exchange Server")).toBe("Exchange Server")
    expect(shortProductLabel("Windows Server 2019")).toBe("Windows Server 2019")
    expect(shortProductLabel("FortiOS")).toBe("FortiOS")
  })
})

describe("advisoryVersionHint", () => {
  it("asks for the full OS build for Windows Server, nothing special elsewhere", () => {
    expect(advisoryVersionHint("microsoft")).toMatchObject({ example: "10.0.20348.5761" })
    expect(advisoryVersionHint("microsoft")!.help).toContain("cmd /c ver")
    expect(advisoryVersionHint("fortinet")).toBeNull()
  })

  it("asks for the file version of a .NET runtime and the ExSetup.exe build of Exchange", () => {
    expect(advisoryVersionHint("microsoft", "Microsoft .NET Framework 4.8.1 on Windows Server 2025")).toMatchObject({ example: "4.8.9366.0" })
    expect(advisoryVersionHint("microsoft", "Microsoft .NET Framework 3.5 on Windows Server 2022")).toMatchObject({ example: "2.0.50727.9192" })
    expect(advisoryVersionHint("microsoft", "Microsoft Exchange Server")!.help).toContain("ExSetup.exe")
    expect(advisoryVersionHint("microsoft", "Microsoft SQL Server")).toMatchObject({ example: "16.0.4335.5" })
    expect(advisoryVersionHint("microsoft", "Windows Server 2022")!.help).toContain("cmd /c ver")
    expect(advisoryVersionHint("fortinet", "FortiOS")).toBeNull()
  })
})

import { splitList } from "./format";

export type SubjectForm = {
  commonName: string;
  organization: string;
  organizationalUnit: string;
  locality: string;
  province: string;
  country: string;
  dnsNames: string;
  emails: string;
  ips: string;
  uris: string;
};

export const emptySubjectForm: SubjectForm = {
  commonName: "",
  organization: "",
  organizationalUnit: "",
  locality: "",
  province: "",
  country: "",
  dnsNames: "",
  emails: "",
  ips: "",
  uris: "",
};

function parseURI(value: string) {
  try {
    const parsed = new URL(value);
    return {
      Scheme: parsed.protocol.replace(/:$/, ""),
      Opaque: "",
      User: null,
      Host: parsed.host,
      Path: parsed.pathname,
      Fragment: parsed.hash.replace(/^#/, ""),
      RawQuery: parsed.search.replace(/^\?/, ""),
      RawPath: "",
      RawFragment: "",
      ForceQuery: false,
      OmitHost: false,
    };
  } catch {
    return {
      Scheme: "",
      Opaque: value,
      User: null,
      Host: "",
      Path: "",
      Fragment: "",
      RawQuery: "",
      RawPath: "",
      RawFragment: "",
      ForceQuery: false,
      OmitHost: false,
    };
  }
}

export function buildSubject(form: SubjectForm) {
  return {
    Country: splitList(form.country),
    Organization: splitList(form.organization),
    OrganizationalUnit: splitList(form.organizationalUnit),
    Locality: splitList(form.locality),
    Province: splitList(form.province),
    StreetAddress: [] as string[],
    PostalCode: [] as string[],
    SerialNumber: "",
    CommonName: form.commonName.trim(),
    Names: [] as unknown[],
    ExtraNames: [] as unknown[],
  };
}

export function buildSANs(form: SubjectForm) {
  return {
    DNSNames: splitList(form.dnsNames),
    EmailAddresses: splitList(form.emails),
    IPAddresses: splitList(form.ips),
    URIs: splitList(form.uris).map(parseURI),
  };
}

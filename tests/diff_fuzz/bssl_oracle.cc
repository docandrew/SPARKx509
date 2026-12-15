// C++ BoringSSL PKI oracle for SPARKx509 differential fuzzing.
// Exposes C-callable wrappers around bssl::ParsedCertificate, CRL, OCSP, and
// NameConstraints so an in-process Ada harness can fuzz at 50k+ cases/sec.

#include <cstdint>
#include <cstring>
#include <map>
#include <memory>
#include <optional>
#include <string>
#include <vector>

#include <openssl/bytestring.h>
#include <openssl/ec.h>
#include <openssl/ec_key.h>
#include <openssl/evp.h>
#include <openssl/nid.h>
#include <openssl/pool.h>
#include <openssl/x509.h>

#include "pki/cert_errors.h"
#include "pki/crl.h"
#include "pki/general_names.h"
#include "pki/input.h"
#include "pki/name_constraints.h"
#include "pki/ocsp.h"
#include "pki/parse_certificate.h"
#include "pki/parsed_certificate.h"
#include "pki/parser.h"
#include "pki/signature_algorithm.h"
#include "pki/verify_name_match.h"

using namespace bssl;

extern "C" {

struct BsslCertResult {
  int32_t ok;                 // ParsedCertificate::Create succeeded
  int32_t spki_ok;            // EVP_parse_public_key succeeded with 0 trailing bytes
  int32_t sig_algo_match;     // inner == outer sig alg TLV and recognized
  int32_t has_unknown_crit;   // any critical ext outside standard X.509 set
  int32_t version;            // 1, 2, or 3
  int32_t is_ca;              // basicConstraints.is_ca
  int32_t has_pathlen;        // basicConstraints.has_path_len
  int32_t pathlen;            // basicConstraints.path_len
  int32_t has_ku;
  int32_t ku_digital_sig;
  int32_t ku_key_enc;
  int32_t ku_key_cert_sign;
  int32_t ku_crl_sign;
  int32_t has_eku;
  int32_t has_san;
  int32_t dns_san_count;
  int32_t ip_san_count;
  int32_t has_nc;
  int32_t has_permitted_nc;
  int32_t has_excluded_nc;
  int32_t nb_year, nb_month, nb_day, nb_hour, nb_min, nb_sec;
  int32_t na_year, na_month, na_day, na_hour, na_min, na_sec;
  int32_t pk_algo;            // 0=other, 1=RSA, 2=P256, 3=P384, 4=Ed25519
  char    err_tag[128];
};

struct BsslCrlResult {
  int32_t ok;
  int32_t version;            // 1 or 2
  int32_t has_next_update;
  int32_t revoked_count;
  int32_t has_idp;
  int32_t idp_only_user;
  int32_t idp_only_ca;
  int32_t has_unknown_crit;
  int32_t sig_algo_match;
  char    err_tag[128];
};

struct BsslOcspResult {
  int32_t ok;
  int32_t response_status;    // 0..6
  int32_t single_count;
  int32_t first_cert_status;  // 0=GOOD, 1=REVOKED, 2=UNKNOWN
  int32_t has_unknown_crit;
  char    err_tag[128];
};

static void copy_tag(char *dst, size_t cap, const std::string &s) {
  size_t n = 0;
  for (char c : s) {
    if (c == '\n' || c == '\r') {
      if (n > 0) break;
      continue;
    }
    if (n + 1 >= cap) break;
    dst[n++] = c;
  }
  dst[n] = '\0';
}

static bool is_known_cert_ext(der::Input oid) {
  static const uint8_t kTLSFeatureOid[] = {0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x01, 0x18};
  static const uint8_t kOCSPNoCheckOid[] = {0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x30, 0x01, 0x05};
  return oid == der::Input(kBasicConstraintsOid) ||
         oid == der::Input(kKeyUsageOid) ||
         oid == der::Input(kExtKeyUsageOid) ||
         oid == der::Input(kSubjectAltNameOid) ||
         oid == der::Input(kNameConstraintsOid) ||
         oid == der::Input(kAuthorityKeyIdentifierOid) ||
         oid == der::Input(kSubjectKeyIdentifierOid) ||
         oid == der::Input(kAuthorityInfoAccessOid) ||
         oid == der::Input(kCrlDistributionPointsOid) ||
         oid == der::Input(kCertificatePoliciesOid) ||
         oid == der::Input(kPolicyMappingsOid) ||
         oid == der::Input(kPolicyConstraintsOid) ||
         oid == der::Input(kInhibitAnyPolicyOid) ||
         oid == der::Input(kTLSFeatureOid) ||
         oid == der::Input(kOCSPNoCheckOid);
}

void bssl_parse_cert(const uint8_t *der_bytes, size_t len, BsslCertResult *out) {
  std::memset(out, 0, sizeof(*out));
  bssl::UniquePtr<CRYPTO_BUFFER> buf(CRYPTO_BUFFER_new(der_bytes, len, nullptr));
  if (!buf) {
    copy_tag(out->err_tag, sizeof(out->err_tag), "alloc_fail");
    return;
  }

  ParseCertificateOptions opts;
  CertErrors errors;
  std::shared_ptr<const ParsedCertificate> cert =
      ParsedCertificate::Create(std::move(buf), opts, &errors);
  if (!cert) {
    std::string msg = errors.ToDebugString();
    // Extract first error line (after "ERROR: " if present)
    size_t pos = msg.find("ERROR: ");
    if (pos != std::string::npos) msg = msg.substr(pos + 7);
    if (msg.empty()) msg = "parse_failed";
    copy_tag(out->err_tag, sizeof(out->err_tag), msg);
    return;
  }

  out->ok = 1;
  switch (cert->tbs().version) {
    case CertificateVersion::V1: out->version = 1; break;
    case CertificateVersion::V2: out->version = 2; break;
    case CertificateVersion::V3: out->version = 3; break;
  }

  out->sig_algo_match =
      (cert->tbs().signature_algorithm_tlv == cert->signature_algorithm_tlv() &&
       cert->signature_algorithm().has_value()) ? 1 : 0;

  // SPKI validation via EVP_parse_public_key
  {
    CBS cbs;
    CBS_init(&cbs, cert->tbs().spki_tlv.data(), cert->tbs().spki_tlv.size());
    bssl::UniquePtr<EVP_PKEY> pkey(EVP_parse_public_key(&cbs));
    if (pkey && CBS_len(&cbs) == 0) {
      out->spki_ok = 1;
      int id = EVP_PKEY_id(pkey.get());
      if (id == EVP_PKEY_RSA) {
        out->pk_algo = 1;
      } else if (id == EVP_PKEY_EC) {
        const EC_KEY *ec = EVP_PKEY_get0_EC_KEY(pkey.get());
        if (ec && EC_KEY_get0_group(ec)) {
          int nid = EC_GROUP_get_curve_name(EC_KEY_get0_group(ec));
          if (nid == NID_X9_62_prime256v1) out->pk_algo = 2;
          else if (nid == NID_secp384r1) out->pk_algo = 3;
        }
      } else if (id == EVP_PKEY_ED25519) {
        out->pk_algo = 4;
      }
    }
  }

  for (const auto &kv : cert->extensions()) {
    if (kv.second.critical && !is_known_cert_ext(kv.first)) {
      out->has_unknown_crit = 1;
      break;
    }
  }

  if (cert->has_basic_constraints()) {
    out->is_ca = cert->basic_constraints().is_ca ? 1 : 0;
    out->has_pathlen = cert->basic_constraints().has_path_len ? 1 : 0;
    out->pathlen = static_cast<int32_t>(cert->basic_constraints().path_len);
  }

  if (cert->has_key_usage()) {
    out->has_ku = 1;
    out->ku_digital_sig = cert->key_usage().AssertsBit(KEY_USAGE_BIT_DIGITAL_SIGNATURE) ? 1 : 0;
    out->ku_key_enc = cert->key_usage().AssertsBit(KEY_USAGE_BIT_KEY_ENCIPHERMENT) ? 1 : 0;
    out->ku_key_cert_sign = cert->key_usage().AssertsBit(KEY_USAGE_BIT_KEY_CERT_SIGN) ? 1 : 0;
    out->ku_crl_sign = cert->key_usage().AssertsBit(KEY_USAGE_BIT_CRL_SIGN) ? 1 : 0;
  }

  out->has_eku = cert->has_extended_key_usage() ? 1 : 0;
  if (cert->has_subject_alt_names() && cert->subject_alt_names()) {
    out->has_san = 1;
    out->dns_san_count = static_cast<int32_t>(cert->subject_alt_names()->dns_names.size());
    out->ip_san_count = static_cast<int32_t>(cert->subject_alt_names()->ip_addresses.size());
  }

  if (cert->has_name_constraints()) {
    out->has_nc = 1;
    const auto &nc = cert->name_constraints();
    out->has_permitted_nc = (nc.permitted_subtrees().present_name_types != 0) ? 1 : 0;
    out->has_excluded_nc = (nc.excluded_subtrees().present_name_types != 0) ? 1 : 0;
  }

  out->nb_year  = cert->tbs().validity_not_before.year;
  out->nb_month = cert->tbs().validity_not_before.month;
  out->nb_day   = cert->tbs().validity_not_before.day;
  out->nb_hour  = cert->tbs().validity_not_before.hours;
  out->nb_min   = cert->tbs().validity_not_before.minutes;
  out->nb_sec   = cert->tbs().validity_not_before.seconds;

  out->na_year  = cert->tbs().validity_not_after.year;
  out->na_month = cert->tbs().validity_not_after.month;
  out->na_day   = cert->tbs().validity_not_after.day;
  out->na_hour  = cert->tbs().validity_not_after.hours;
  out->na_min   = cert->tbs().validity_not_after.minutes;
  out->na_sec   = cert->tbs().validity_not_after.seconds;
}

void bssl_parse_crl(const uint8_t *der_bytes, size_t len, BsslCrlResult *out) {
  std::memset(out, 0, sizeof(*out));
  der::Input crl_in(der_bytes, len);
  der::Input tbs_tlv, sig_alg_tlv;
  der::BitString sig_val;
  if (!ParseCrlCertificateList(crl_in, &tbs_tlv, &sig_alg_tlv, &sig_val)) {
    copy_tag(out->err_tag, sizeof(out->err_tag), "crl_outer_fail");
    return;
  }

  ParsedCrlTbsCertList tbs;
  if (!ParseCrlTbsCertList(tbs_tlv, &tbs)) {
    copy_tag(out->err_tag, sizeof(out->err_tag), "crl_tbs_fail");
    return;
  }

  auto alg = ParseSignatureAlgorithm(sig_alg_tlv);
  out->sig_algo_match = (alg.has_value() && tbs.signature_algorithm_tlv == sig_alg_tlv) ? 1 : 0;
  out->version = (tbs.version == CrlVersion::V2) ? 2 : 1;
  out->has_next_update = tbs.next_update.has_value() ? 1 : 0;

  // Walk revokedCertificates using BoringSSL's parser rules
  if (tbs.revoked_certificates_tlv.has_value()) {
    der::Parser rev_outer(*tbs.revoked_certificates_tlv);
    der::Parser rev_seq;
    if (!rev_outer.ReadSequence(&rev_seq) || rev_outer.HasMore()) {
      copy_tag(out->err_tag, sizeof(out->err_tag), "crl_revoked_seq_fail");
      return;
    }
    int32_t count = 0;
    while (rev_seq.HasMore()) {
      der::Parser entry;
      if (!rev_seq.ReadSequence(&entry)) {
        copy_tag(out->err_tag, sizeof(out->err_tag), "crl_entry_seq_fail");
        return;
      }
      der::Input serial;
      if (!entry.ReadTag(CBS_ASN1_INTEGER, &serial)) {
        copy_tag(out->err_tag, sizeof(out->err_tag), "crl_entry_serial_fail");
        return;
      }
      CBS_ASN1_TAG time_tag;
      der::Input time_val;
      if (!entry.ReadTagAndValue(&time_tag, &time_val)) {
        copy_tag(out->err_tag, sizeof(out->err_tag), "crl_entry_time_fail");
        return;
      }
      der::GeneralizedTime rev_date;
      bool time_ok = false;
      if (time_tag == CBS_ASN1_UTCTIME) {
        time_ok = der::ParseUTCTime(time_val, &rev_date);
      } else if (time_tag == CBS_ASN1_GENERALIZEDTIME) {
        time_ok = der::ParseGeneralizedTime(time_val, &rev_date);
      }
      if (!time_ok) {
        copy_tag(out->err_tag, sizeof(out->err_tag), "crl_entry_time_fail");
        return;
      }
      if (entry.HasMore()) {
        if (tbs.version != CrlVersion::V2) {
          copy_tag(out->err_tag, sizeof(out->err_tag), "crl_v1_entry_ext");
          return;
        }
        der::Input ext_tlv;
        if (!entry.ReadRawTLV(&ext_tlv) || entry.HasMore()) {
          copy_tag(out->err_tag, sizeof(out->err_tag), "crl_entry_ext_trailing");
          return;
        }
        std::map<der::Input, ParsedExtension> entry_exts;
        if (!ParseExtensions(ext_tlv, &entry_exts)) {
          copy_tag(out->err_tag, sizeof(out->err_tag), "crl_entry_ext_parse_fail");
          return;
        }
        for (const auto &kv : entry_exts) {
          if (kv.second.critical) {
            out->has_unknown_crit = 1;
          }
        }
      }
      count++;
    }
    out->revoked_count = count;
  }

  // Walk crlExtensions
  if (tbs.crl_extensions_tlv.has_value()) {
    std::map<der::Input, ParsedExtension> exts;
    if (!ParseExtensions(*tbs.crl_extensions_tlv, &exts)) {
      copy_tag(out->err_tag, sizeof(out->err_tag), "crl_ext_parse_fail");
      return;
    }
    static const uint8_t kIdpOid[] = {0x55, 0x1d, 0x1c};
    ParsedExtension idp;
    if (ConsumeExtension(der::Input(kIdpOid), &exts, &idp)) {
      out->has_idp = 1;
      std::unique_ptr<GeneralNames> dp_names;
      ContainedCertsType cert_type = ContainedCertsType::ANY_CERTS;
      if (!ParseIssuingDistributionPoint(idp.value, &dp_names, &cert_type)) {
        copy_tag(out->err_tag, sizeof(out->err_tag), "crl_idp_fail");
        return;
      }
      out->idp_only_user = (cert_type == ContainedCertsType::USER_CERTS) ? 1 : 0;
      out->idp_only_ca = (cert_type == ContainedCertsType::CA_CERTS) ? 1 : 0;
    }
    static const uint8_t kCRLNumberOid[] = {0x55, 0x1d, 0x14};
    static const uint8_t kDeltaCRLOid[]  = {0x55, 0x1d, 0x1b};
    for (const auto &kv : exts) {
      if (kv.second.critical) {
        bool known = (kv.first == der::Input(kAuthorityKeyIdentifierOid) ||
                      kv.first == der::Input(kCRLNumberOid) ||
                      kv.first == der::Input(kDeltaCRLOid));
        if (!known) out->has_unknown_crit = 1;
      }
    }
  }

  out->ok = 1;
}

void bssl_parse_ocsp(const uint8_t *der_bytes, size_t len, BsslOcspResult *out) {
  std::memset(out, 0, sizeof(*out));
  der::Input in(der_bytes, len);
  OCSPResponse resp;
  if (!ParseOCSPResponse(in, &resp)) {
    copy_tag(out->err_tag, sizeof(out->err_tag), "ocsp_outer_fail");
    return;
  }

  out->response_status = static_cast<int32_t>(resp.status);
  if (resp.status != OCSPResponse::ResponseStatus::SUCCESSFUL) {
    out->ok = 1;
    return;
  }

  OCSPResponseData data;
  if (!ParseOCSPResponseData(resp.data, &data)) {
    copy_tag(out->err_tag, sizeof(out->err_tag), "ocsp_data_fail");
    return;
  }

  if (data.has_extensions) {
    std::map<der::Input, ParsedExtension> exts;
    if (!ParseExtensions(data.extensions, &exts)) {
      copy_tag(out->err_tag, sizeof(out->err_tag), "ocsp_resp_ext_fail");
      return;
    }
    for (const auto &kv : exts) {
      if (kv.second.critical) out->has_unknown_crit = 1;
    }
  }

  out->single_count = static_cast<int32_t>(data.responses.size());
  for (size_t i = 0; i < data.responses.size(); ++i) {
    OCSPSingleResponse single;
    if (!ParseOCSPSingleResponse(data.responses[i], &single)) {
      copy_tag(out->err_tag, sizeof(out->err_tag), "ocsp_single_fail");
      return;
    }
    OCSPCertID cid;
    if (!ParseOCSPCertID(single.cert_id_tlv, &cid)) {
      copy_tag(out->err_tag, sizeof(out->err_tag), "ocsp_certid_fail");
      return;
    }
    if (single.has_extensions) {
      std::map<der::Input, ParsedExtension> sexts;
      if (!ParseExtensions(single.extensions, &sexts)) {
        copy_tag(out->err_tag, sizeof(out->err_tag), "ocsp_single_ext_fail");
        return;
      }
      for (const auto &kv : sexts) {
        if (kv.second.critical) out->has_unknown_crit = 1;
      }
    }
    if (i == 0) {
      out->first_cert_status = static_cast<int32_t>(single.cert_status.status);
    }
  }

  out->ok = 1;
}

int32_t bssl_check_nc(const uint8_t *issuer_der, size_t issuer_len,
                      const uint8_t *leaf_der, size_t leaf_len) {
  bssl::UniquePtr<CRYPTO_BUFFER> ibuf(CRYPTO_BUFFER_new(issuer_der, issuer_len, nullptr));
  bssl::UniquePtr<CRYPTO_BUFFER> lbuf(CRYPTO_BUFFER_new(leaf_der, leaf_len, nullptr));
  if (!ibuf || !lbuf) return -1;
  ParseCertificateOptions opts;
  CertErrors ierr, lerr, ncerr;
  auto icert = ParsedCertificate::Create(std::move(ibuf), opts, &ierr);
  auto lcert = ParsedCertificate::Create(std::move(lbuf), opts, &lerr);
  if (!icert || !lcert) return -1;
  if (!icert->has_name_constraints()) return 1;
  icert->name_constraints().IsPermittedCert(
      lcert->normalized_subject(), lcert->subject_alt_names(), &ncerr);
  return ncerr.ContainsAnyErrorWithSeverity(CertError::SEVERITY_HIGH) ? 0 : 1;
}

// Hostname / IP matching oracle using BoringSSL's X509_check_ip_asc + X509_check_host.
// Returns: 1 = match, 0 = no match, -1 = cert failed d2i_X509.
int32_t bssl_match_hostname(const uint8_t *cert_der, size_t cert_len,
                            const char *host, size_t host_len,
                            int32_t never_check_subject) {
  const uint8_t *p = cert_der;
  bssl::UniquePtr<X509> x(d2i_X509(nullptr, &p, static_cast<long>(cert_len)));
  if (!x || static_cast<size_t>(p - cert_der) != cert_len) {
    return -1;
  }

  // Check for embedded NUL (cannot be a valid IP literal)
  bool has_nul = false;
  for (size_t i = 0; i < host_len; ++i) {
    if (host[i] == '\0') {
      has_nul = true;
      break;
    }
  }

  if (!has_nul && host_len > 0) {
    std::string host_str(host, host_len);
    int ip_rc = X509_check_ip_asc(x.get(), host_str.c_str(), 0);
    if (ip_rc == 1) return 1;
    if (ip_rc == 0) return 0;
    // ip_rc < 0 means host_str is not an IP literal -> fall through to DNS check
  }

  unsigned int flags = never_check_subject ? X509_CHECK_FLAG_NEVER_CHECK_SUBJECT : 0;
  int host_rc = X509_check_host(x.get(), host, host_len, flags, nullptr);
  return (host_rc == 1) ? 1 : 0;
}

// RFC 5280 §7.1 Distinguished Name matching oracle (bssl::VerifyNameMatch).
// Inputs are raw RDNSequence content bytes (without outer 0x30 SEQUENCE tag).
// Returns: 1 = equal, 0 = not equal, -1 = either name failed NormalizeName.
int32_t bssl_verify_name_match(const uint8_t *a_rdn, size_t a_len,
                               const uint8_t *b_rdn, size_t b_len) {
  der::Input a_in(a_rdn, a_len);
  der::Input b_in(b_rdn, b_len);
  std::string na, nb;
  CertErrors ea, eb;
  if (!NormalizeName(a_in, &na, &ea) || !NormalizeName(b_in, &nb, &eb)) {
    return -1;
  }
  return VerifyNameMatch(a_in, b_in) ? 1 : 0;
}

// CRL revoked-serial lookup oracle (bssl::GetCRLStatusForCert).
// Returns: 1 = REVOKED, 0 = GOOD, -1 = UNKNOWN / parse error.
int32_t bssl_crl_lookup(const uint8_t *crl_der, size_t crl_len,
                        const uint8_t *serial, size_t serial_len) {
  der::Input crl_in(crl_der, crl_len);
  der::Input tbs_tlv, sig_alg_tlv;
  der::BitString sig_val;
  if (!ParseCrlCertificateList(crl_in, &tbs_tlv, &sig_alg_tlv, &sig_val)) {
    return -1;
  }
  ParsedCrlTbsCertList tbs;
  if (!ParseCrlTbsCertList(tbs_tlv, &tbs)) {
    return -1;
  }
  CRLRevocationStatus st = GetCRLStatusForCert(
      der::Input(serial, serial_len), tbs.version, tbs.revoked_certificates_tlv);
  if (st == CRLRevocationStatus::REVOKED) return 1;
  if (st == CRLRevocationStatus::GOOD) return 0;
  return -1;
}

// CRL DistributionPoint vs IssuingDistributionPoint matching oracle.
// Returns: 1 = match, 0 = no match, -1 = missing DP/IDP or unsupported/unparseable.
int32_t bssl_dp_name_matches(const uint8_t *cert_der, size_t cert_len,
                             const uint8_t *crl_der, size_t crl_len) {
  bssl::UniquePtr<CRYPTO_BUFFER> cbuf(CRYPTO_BUFFER_new(cert_der, cert_len, nullptr));
  if (!cbuf) return -1;
  ParseCertificateOptions opts;
  CertErrors cerr;
  auto cert = ParsedCertificate::Create(std::move(cbuf), opts, &cerr);
  if (!cert) return -1;

  ParsedExtension dp_ext;
  if (!cert->GetExtension(der::Input(kCrlDistributionPointsOid), &dp_ext)) {
    return -1;
  }
  std::vector<ParsedDistributionPoint> dps;
  if (!ParseCrlDistributionPoints(dp_ext.value, &dps)) {
    return -1;
  }

  der::Input crl_in(crl_der, crl_len);
  der::Input tbs_tlv, sig_alg_tlv;
  der::BitString sig_val;
  if (!ParseCrlCertificateList(crl_in, &tbs_tlv, &sig_alg_tlv, &sig_val)) {
    return -1;
  }
  ParsedCrlTbsCertList tbs;
  if (!ParseCrlTbsCertList(tbs_tlv, &tbs) || !tbs.crl_extensions_tlv.has_value()) {
    return -1;
  }
  std::map<der::Input, ParsedExtension> exts;
  if (!ParseExtensions(*tbs.crl_extensions_tlv, &exts)) {
    return -1;
  }
  static const uint8_t kIdpOid[] = {0x55, 0x1d, 0x1c};
  ParsedExtension idp;
  if (!ConsumeExtension(der::Input(kIdpOid), &exts, &idp)) {
    return -1;
  }
  std::unique_ptr<GeneralNames> idp_names;
  ContainedCertsType cert_type = ContainedCertsType::ANY_CERTS;
  if (!ParseIssuingDistributionPoint(idp.value, &idp_names, &cert_type) || !idp_names) {
    return -1;
  }

  for (const auto &dp : dps) {
    if (!dp.distribution_point_fullname) continue;
    const auto &fn = *dp.distribution_point_fullname;
    for (const auto &u1 : fn.uniform_resource_identifiers) {
      for (const auto &u2 : idp_names->uniform_resource_identifiers) {
        if (u1 == u2) return 1;
      }
    }
    for (const auto &d1 : fn.dns_names) {
      for (const auto &d2 : idp_names->dns_names) {
        if (d1 == d2) return 1;
      }
    }
    for (const auto &i1 : fn.ip_addresses) {
      for (const auto &i2 : idp_names->ip_addresses) {
        if (i1 == i2) return 1;
      }
    }
    for (const auto &n1 : fn.directory_names) {
      for (const auto &n2 : idp_names->directory_names) {
        if (n1 == n2) return 1;
      }
    }
  }
  return 0;
}

}  // extern "C"

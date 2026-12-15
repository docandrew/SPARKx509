with Interfaces; use Interfaces;

--  X.509 Certificate Parser (SPARK-verified)
--
--  Certificates are parsed from DER-encoded byte sequences.
--  The Certificate type stores:
--    - Crypto fields (key, signature) in fixed-size internal buffers
--    - Name/extension fields as Span offsets into the original DER
--
--  Callers keep the DER buffer alive and pass it to getters that
--  need to resolve name fields. Crypto getters are self-contained.
--
--  Usage:
--    Parse (DER, Cert, OK);
--    if OK and then Has_Subject_CN (Cert) then
--       CN_Span := Subject_CN (Cert);
--       --  DER (CN_Span.First .. CN_Span.Last) is the CN bytes
--    end if;
--    if PK_Algorithm (Cert) = Algo_RSA then
--       --  PK_Data (Cert) returns the modulus bytes
--    end if;

package X509 with
   SPARK_Mode => On
is
   subtype Byte is Unsigned_8;
   subtype N32  is Unsigned_32;

   type Byte_Seq is array (N32 range <>) of Byte;

   ----------------------------------------------------------------------------
   --  Algorithm identifiers
   ----------------------------------------------------------------------------

   type Algorithm_ID is
     (Algo_Unknown,
      --  Signature algorithms
      Algo_RSA_PKCS1_SHA1,
      Algo_RSA_PKCS1_SHA256,
      Algo_RSA_PKCS1_SHA384,
      Algo_RSA_PKCS1_SHA512,
      Algo_RSA_PSS,
      Algo_RSA_PSS_SHA384,
      Algo_RSA_PSS_SHA512,
      Algo_ECDSA_P256_SHA256,
      Algo_ECDSA_P384_SHA384,
      Algo_Ed25519,
      --  Post-quantum signature / public key algorithms (RFC 9881 / FIPS 204)
      Algo_ML_DSA_44,
      Algo_ML_DSA_65,
      Algo_ML_DSA_87,
      --  Public key algorithms
      Algo_RSA,
      Algo_EC_P256,
      Algo_EC_P384,
      Algo_EC_Ed25519);

   function Is_Post_Quantum_Algorithm (Algo : Algorithm_ID) return Boolean is
     (Algo in Algo_ML_DSA_44 | Algo_ML_DSA_65 | Algo_ML_DSA_87);

   --  Algorithm domain separation (X509-H4): public-key OIDs must never be
   --  accepted as signature algorithms, nor signature OIDs as SPKI algorithms.
   function Is_Valid_PK_Algorithm (Algo : Algorithm_ID) return Boolean is
     (Algo in Algo_RSA | Algo_EC_P256 | Algo_EC_P384 | Algo_Ed25519
            | Algo_EC_Ed25519 | Algo_ML_DSA_44 | Algo_ML_DSA_65 | Algo_ML_DSA_87);

   function Is_Valid_Sig_Algorithm (Algo : Algorithm_ID) return Boolean is
     (Algo in Algo_RSA_PKCS1_SHA1 .. Algo_ML_DSA_87);

   ----------------------------------------------------------------------------
   --  Span: a byte range [First..Last] into the DER buffer
   --  Present = False means the field was not found during parsing.
   ----------------------------------------------------------------------------

   type Span is record
      First   : N32     := 0;
      Last    : N32     := 0;
      Present : Boolean := False;
   end record;

   function Span_Length (S : Span) return N32 is
     (if S.Present and then S.Last >= S.First
      then S.Last - S.First + 1
      else 0);

   ----------------------------------------------------------------------------
   --  Date/time (pure record, no exceptions, fully SPARK)
   ----------------------------------------------------------------------------

   type Date_Time is record
      Year   : Natural := 0;
      Month  : Natural := 0;
      Day    : Natural := 0;
      Hour   : Natural := 0;
      Minute : Natural := 0;
      Second : Natural := 0;
   end record;

   function DT_Before (A, B : Date_Time) return Boolean is
     (A.Year < B.Year
      or else (A.Year = B.Year and A.Month < B.Month)
      or else (A.Year = B.Year and A.Month = B.Month and A.Day < B.Day)
      or else (A.Year = B.Year and A.Month = B.Month and A.Day = B.Day
               and A.Hour < B.Hour)
      or else (A.Year = B.Year and A.Month = B.Month and A.Day = B.Day
               and A.Hour = B.Hour and A.Minute < B.Minute)
      or else (A.Year = B.Year and A.Month = B.Month and A.Day = B.Day
               and A.Hour = B.Hour and A.Minute = B.Minute
               and A.Second < B.Second));

   function DT_Before_Or_Equal (A, B : Date_Time) return Boolean is
     (not DT_Before (B, A));

   --  Gregorian calendar validity (exact leap-year rule)
   function Is_Leap_Year (Y : Natural) return Boolean is
     ((Y mod 4 = 0 and then Y mod 100 /= 0) or else Y mod 400 = 0);

   function Days_In_Month (Y, M : Natural) return Natural is
     (case M is
        when 1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        when 4 | 6 | 9 | 11              => 30,
        when 2                           => (if Is_Leap_Year (Y) then 29 else 28),
        when others                      => 0);

   function Is_Valid_Date_Time (T : Date_Time) return Boolean is
     (T.Month in 1 .. 12
      and then T.Day in 1 .. Days_In_Month (T.Year, T.Month)
      and then T.Hour <= 23
      and then T.Minute <= 59
      and then T.Second <= 59);

   ----------------------------------------------------------------------------
   --  Certificate (opaque type)
   ----------------------------------------------------------------------------

   type Certificate is private;

   ----------------------------------------------------------------------------
   --  Span validity — proves all DER offsets are in range
   ----------------------------------------------------------------------------

   --  True if a single span is within DER'Range (or not present)
   function Span_In_Range (S : Span; DER_Last : N32) return Boolean is
     (not S.Present or else (S.First <= S.Last and then S.Last <= DER_Last));

   --  True if all spans in the certificate point within DER(0..DER_Last).
   --  This is the central safety predicate: if Spans_Valid holds, then
   --  every getter that resolves a span against the DER is safe.
   function Spans_Valid
     (Cert     : Certificate;
      DER_Last : N32) return Boolean;

   --  Algorithms are recognized (not Algo_Unknown) and match
   function Algorithms_Valid (Cert : Certificate) return Boolean;

   ----------------------------------------------------------------------------
   --  Parser
   ----------------------------------------------------------------------------

   procedure Parse
     (DER  : in     Byte_Seq;
      Cert :    out Certificate;
      OK   :    out Boolean)
   with Pre  => DER'First = 0 and DER'Last < N32'Last,
        Post => (if OK then
                   Is_Valid (Cert)
                   and then Spans_Valid (Cert, DER'Last)
                   and then SAN_Count (Cert) <= Max_SANs
                   and then IP_SAN_Count (Cert) <= Max_SANs
                   and then PK_Length (Cert) <= Max_PK_Bytes
                   and then Sig_Length (Cert) <= Max_Sig_Bytes
                   and then Is_Valid_Date_Time (Not_Before (Cert))
                   and then Is_Valid_Date_Time (Not_After (Cert))
                   and then Name_Constraints_Vetted (DER, Cert)
                   and then (PK_Algorithm (Cert) = Algo_Unknown
                             or else Is_Valid_PK_Algorithm (PK_Algorithm (Cert)))
                   and then (Sig_Algorithm (Cert) = Algo_Unknown
                             or else Is_Valid_Sig_Algorithm (Sig_Algorithm (Cert)))
                   and then (Sig_Algorithm_2 (Cert) = Algo_Unknown
                             or else Is_Valid_Sig_Algorithm (Sig_Algorithm_2 (Cert)))
                   and then (if Has_Unhandled_Critical_Policy (Cert) then
                               Has_Unknown_Critical_Extension (Cert)));

   ----------------------------------------------------------------------------
   --  Validity & version
   ----------------------------------------------------------------------------

   function Is_Valid   (Cert : Certificate) return Boolean;
   function Version    (Cert : Certificate) return Natural;

   ----------------------------------------------------------------------------
   --  Name field getters (return Spans into the DER)
   --  Caller uses the span to slice the original DER buffer.
   ----------------------------------------------------------------------------

   --  Issuer fields
   function Issuer_CN       (Cert : Certificate) return Span;
   function Issuer_Org      (Cert : Certificate) return Span;
   function Issuer_Country  (Cert : Certificate) return Span;

   --  Subject fields
   function Subject_CN      (Cert : Certificate) return Span;
   function Subject_Org     (Cert : Certificate) return Span;
   function Subject_Country (Cert : Certificate) return Span;

   --  Convenience: check presence
   function Has_Issuer_CN   (Cert : Certificate) return Boolean;
   function Has_Subject_CN  (Cert : Certificate) return Boolean;

   ----------------------------------------------------------------------------
   --  Subject Alternative Names
   ----------------------------------------------------------------------------

   Max_SANs : constant := 16;
   --  TODO: Google certs have 137+ DNS SANs but increasing this
   --  bloats Certificate (and thus Cert_Pool/Root_Pool) significantly.
   --  Need to decouple SAN storage from the Certificate record.

   function SAN_Count (Cert : Certificate) return Natural;
   function SAN_DNS   (Cert : Certificate; Index : Positive) return Span
   with Pre => Index >= 1 and Index <= SAN_Count (Cert)
               and SAN_Count (Cert) <= Max_SANs;

   function IP_SAN_Count (Cert : Certificate) return Natural;
   function IP_SAN       (Cert : Certificate; Index : Positive) return Span
   with Pre => Index >= 1 and Index <= IP_SAN_Count (Cert)
               and IP_SAN_Count (Cert) <= Max_SANs;

   ----------------------------------------------------------------------------
   --  Public key getters (self-contained, copied during parse)
   ----------------------------------------------------------------------------

   Max_PK_Bytes : constant := 2592;  --  ML-DSA-87 public key (2592 B; RSA-8192 = 1024 B)

   function PK_Algorithm  (Cert : Certificate) return Algorithm_ID;
   function PK_Length      (Cert : Certificate) return N32;
   function PK_Data        (Cert : Certificate) return Byte_Seq
   with Pre  => PK_Length (Cert) > 0
                and PK_Length (Cert) <= Max_PK_Bytes,
        Post => PK_Data'Result'First = 0
                and PK_Data'Result'Length = PK_Length (Cert);
   function RSA_Exponent   (Cert : Certificate) return Unsigned_32;

   ----------------------------------------------------------------------------
   --  Signature getters (self-contained, copied during parse)
   ----------------------------------------------------------------------------

   Max_Sig_Bytes : constant := 4627;  --  ML-DSA-87 signature (4627 B; RSA-8192 = 1024 B)

   function Sig_Algorithm  (Cert : Certificate) return Algorithm_ID;
   function Sig_Length      (Cert : Certificate) return N32;
   function Sig_Data        (Cert : Certificate) return Byte_Seq
   with Pre  => Sig_Length (Cert) > 0
                and Sig_Length (Cert) <= Max_Sig_Bytes,
        Post => Sig_Data'Result'First = 0
                and Sig_Data'Result'Length = Sig_Length (Cert);

   ----------------------------------------------------------------------------
   --  TBS (To Be Signed) — span into the DER
   --  Used for signature verification: hash DER(TBS.First..TBS.Last)
   ----------------------------------------------------------------------------

   function TBS (Cert : Certificate) return Span;

   --  subjectPublicKey BIT STRING content (after the unused-bits octet):
   --  for RSA the DER RSAPublicKey SEQUENCE, for EC the point, for
   --  Ed25519 the raw key. This is what RFC 6960 4.1.1 hashes for
   --  CertID.issuerKeyHash and the byKey ResponderID.
   function Subject_Public_Key_Bits (Cert : Certificate) return Span;

   --  Content of the issuer / subject Name SEQUENCEs (byte-level views;
   --  see Issuer_Matches for the RFC 5280 7.1 semantic comparison).
   function Issuer_Raw  (Cert : Certificate) return Span;
   function Subject_Raw (Cert : Certificate) return Span;

   --  cRLDistributionPoints extension value (the SEQUENCE OF
   --  DistributionPoint TLV, RFC 5280 4.2.1.13); not present when the
   --  certificate has no such extension. Consumed by
   --  X509.DER_Ext.DP_Name_Matches for issuingDistributionPoint scoping.
   function CRL_Distribution_Points (Cert : Certificate) return Span;

   ----------------------------------------------------------------------------
   --  Validity dates
   ----------------------------------------------------------------------------

   function Not_Before (Cert : Certificate) return Date_Time;
   function Not_After  (Cert : Certificate) return Date_Time;

   ----------------------------------------------------------------------------
   --  Extension getters
   ----------------------------------------------------------------------------

   function Is_CA         (Cert : Certificate) return Boolean;
   function Has_Path_Len_Constraint (Cert : Certificate) return Boolean;
   function Path_Len_Constraint     (Cert : Certificate) return Natural;
   function Has_Key_Usage (Cert : Certificate) return Boolean;

   --  Key usage bits (RFC 5280 Section 4.2.1.3)
   function KU_Digital_Signature (Cert : Certificate) return Boolean;
   function KU_Key_Encipherment  (Cert : Certificate) return Boolean;
   function KU_Key_Cert_Sign     (Cert : Certificate) return Boolean;
   function KU_CRL_Sign          (Cert : Certificate) return Boolean;

   --  Authority Key Identifier
   function Authority_Key_ID (Cert : Certificate) return Span;
   function AKID_Serial      (Cert : Certificate) return Span;
   function Subject_Key_ID   (Cert : Certificate) return Span;

   ----------------------------------------------------------------------------
   --  Serial number
   ----------------------------------------------------------------------------

   function Serial (Cert : Certificate) return Span;

   ----------------------------------------------------------------------------
   --  Validation
   ----------------------------------------------------------------------------

   --  Check if the certificate is currently within its validity period.
   --  Now is typically Ada.Calendar.Clock.
   function Is_Date_Valid
     (Cert : Certificate;
      Now  : Date_Time) return Boolean
   with Post =>
     Is_Date_Valid'Result =
       (Is_Valid (Cert)
        and then DT_Before_Or_Equal (Not_Before (Cert), Now)
        and then DT_Before_Or_Equal (Now, Not_After (Cert)));

   --  Check if a hostname matches the certificate.
   --  Checks Subject CN and SAN DNS names.
   --  DER is needed to resolve the Span-based name fields.
   function Matches_Hostname
     (Cert     : Certificate;
      DER      : Byte_Seq;
      Hostname : String) return Boolean
   with Pre  => DER'First = 0 and DER'Last < N32'Last
                and Spans_Valid (Cert, DER'Last),
        Post => (if Matches_Hostname'Result then
                   Is_Valid (Cert)
                   and then Hostname'Length > 0
                   and then (for all I in Hostname'Range =>
                               Hostname (I) /= '*'
                               and then Hostname (I) >= '!'
                               and then Hostname (I) <= '~'));

   --  CABF BR 7.1.4.3: if the cert has a Subject CN, it must be a
   --  byte-for-byte copy of a SAN dNSName or iPAddress value.
   --  Returns True if CN is absent, or if CN matches a SAN entry.
   function CN_In_SAN
     (Cert : Certificate;
      DER  : Byte_Seq) return Boolean
   with Pre => DER'First = 0 and DER'Last < N32'Last
               and Spans_Valid (Cert, DER'Last);

   function Is_Self_Issued
     (Cert : Certificate;
      DER  : Byte_Seq) return Boolean
   with Pre => DER'First = 0 and DER'Last < N32'Last
               and Spans_Valid (Cert, DER'Last);

   function AKI_Matches_SKI
     (Cert : Certificate;
      DER  : Byte_Seq) return Boolean
   with Pre => DER'First = 0 and DER'Last < N32'Last
               and Spans_Valid (Cert, DER'Last);

   ----------------------------------------------------------------------------
   --  Chain validation (structural checks between issuer and subject)
   ----------------------------------------------------------------------------

   --  RFC 5280 §7.1: Semantic equality of two DER-encoded Name SEQUENCE
   --  contents (RDN attributes matched by OID; PrintableString/UTF8String
   --  values case-folded and whitespace-normalized).
   function DN_Spans_Equal
     (A_DER : Byte_Seq;
      A     : Span;
      B_DER : Byte_Seq;
      B     : Span) return Boolean
   with Pre  => A_DER'First = 0 and A_DER'Last < N32'Last
                and B_DER'First = 0 and B_DER'Last < N32'Last,
        Post => (if DN_Spans_Equal'Result then
                   A.Present and then B.Present
                   and then A.First <= A.Last and then A.Last <= A_DER'Last
                   and then B.First <= B.Last and then B.Last <= B_DER'Last);

   --  RFC 5280 §7.1: Check if Issuer_DER's subject DN matches Cert_DER's
   --  issuer DN.  Comparison is semantic: RDN attributes are matched by
   --  OID, and PrintableString/UTF8String values are compared after
   --  case folding and whitespace normalization (collapse runs, trim).
   --  Falls back to byte-exact comparison for non-string types.
   function Issuer_Matches
     (Cert      : Certificate;
      Cert_DER  : Byte_Seq;
      Issuer    : Certificate;
      Issuer_DER : Byte_Seq) return Boolean
   with Pre  => Cert_DER'First = 0 and Cert_DER'Last < N32'Last
                and Issuer_DER'First = 0 and Issuer_DER'Last < N32'Last
                and Spans_Valid (Cert, Cert_DER'Last)
                and Spans_Valid (Issuer, Issuer_DER'Last),
        Post => (if Issuer_Matches'Result then
                   Issuer_Raw (Cert).Present
                   and then Subject_Raw (Issuer).Present);
   --  RFC 5280 §7.1: True only if both names are present and
   --  semantically equal after PrintableString/UTF8String
   --  normalization (case folding, whitespace collapsing/trimming).

   --  Check if the issuer's Key Usage allows cert signing.
   --  RFC 5280 §4.2.1.3: keyCertSign bit must be set.
   function Issuer_May_Sign (Issuer : Certificate) return Boolean
   with Post =>
     Issuer_May_Sign'Result =
       (not Has_Key_Usage (Issuer) or else KU_Key_Cert_Sign (Issuer));

   --  The purpose a chain is being validated for, as it applies to the
   --  EKU of the certificates along it.
   type EKU_Purpose is
     (EKU_Server_Auth, EKU_Client_Auth, EKU_Any_Purpose, EKU_Code_Signing);

   --  Check if the issuer's EKU (if present) is compatible with signing a
   --  certificate for Purpose. RFC 5280 §4.2.1.12 leaves EKU on CA
   --  certificates undefined; CA/Browser Forum, Chromium and NSS all read
   --  it as a constraint that must carry the leaf's purpose (or
   --  anyExtendedKeyUsage) in every EKU-bearing intermediate. Absent EKU
   --  is unrestricted. EKU_Any_Purpose accepts either TLS purpose.
   --  EKU_Code_Signing is not a TLS purpose: EKU_Any_Purpose never
   --  admits it, and only id-kp-codeSigning (or anyExtendedKeyUsage)
   --  on the issuer does.
   function Issuer_EKU_Allows_Signing
     (Issuer  : Certificate;
      Purpose : EKU_Purpose := EKU_Any_Purpose) return Boolean
   with Post =>
     Issuer_EKU_Allows_Signing'Result =
       (not Has_EKU (Issuer)
        or else Has_EKU_Any_Purpose (Issuer)
        or else (case Purpose is
                   when EKU_Server_Auth  => Has_EKU_Server_Auth (Issuer),
                   when EKU_Client_Auth  => Has_EKU_Client_Auth (Issuer),
                   when EKU_Any_Purpose  =>
                     Has_EKU_Server_Auth (Issuer)
                     or else Has_EKU_Client_Auth (Issuer),
                   when EKU_Code_Signing => Has_EKU_Code_Signing (Issuer)));

   --  Check if the cert has EKU with id-kp-serverAuth (for TLS server validation).
   function Has_EKU_Server_Auth (Cert : Certificate) return Boolean;
   --  Check if the cert has EKU with id-kp-clientAuth (for TLS client validation).
   function Has_EKU_Client_Auth (Cert : Certificate) return Boolean;
   --  Check if the cert has EKU with id-kp-OCSPSigning (RFC 6960 4.2.2.2,
   --  delegated OCSP responder).
   function Has_EKU_OCSP_Signing (Cert : Certificate) return Boolean;
   --  Check if the cert has EKU with id-kp-codeSigning (RFC 5280
   --  4.2.1.12, signing of downloadable executable code).
   function Has_EKU_Code_Signing (Cert : Certificate) return Boolean;
   --  Check if the cert has EKU with id-kp-emailProtection (RFC 5280
   --  4.2.1.12, email protection).
   function Has_EKU_Email_Protection (Cert : Certificate) return Boolean;
   --  Check if the cert has EKU with id-kp-timeStamping (RFC 5280
   --  4.2.1.12, binding the hash of an object to a time).
   function Has_EKU_Time_Stamping (Cert : Certificate) return Boolean;
   --  Check if the cert has EKU with the Precertificate Signing
   --  Certificate purpose 1.3.6.1.4.1.11129.2.4.4 (RFC 6962 3.1,
   --  Certificate Transparency precertificate signing).
   function Has_EKU_Precert_Signing (Cert : Certificate) return Boolean;
   function Has_EKU_Any_Purpose (Cert : Certificate) return Boolean;
   function Has_EKU (Cert : Certificate) return Boolean;
   function Is_EKU_Critical (Cert : Certificate) return Boolean;

   --  Check if the cert satisfies the issuer's name constraints.
   --  Returns True if no name constraints or all constraints satisfied.
   --  Needs both DER buffers to compare DNS names.
   --  When Force_Check_CN is True (used for leaf certificates, including
   --  CA-as-leaf under Mode_RFC5280), a CN-only certificate is also bound
   --  by permitted dNSName subtrees even if Is_CA (Cert) is True.
   function Satisfies_Name_Constraints
     (Cert           : Certificate;
      Cert_DER       : Byte_Seq;
      Issuer         : Certificate;
      Issuer_DER     : Byte_Seq;
      Force_Check_CN : Boolean := False) return Boolean
   with Pre  => Cert_DER'First = 0 and then Cert_DER'Last < N32'Last
                and then Issuer_DER'First = 0 and then Issuer_DER'Last < N32'Last
                and then Spans_Valid (Cert, Cert_DER'Last)
                and then Spans_Valid (Issuer, Issuer_DER'Last)
                and then Name_Constraints_Vetted (Issuer_DER, Issuer),
        Post => (if Satisfies_Name_Constraints'Result then
                   not (Has_Name_Constraints (Issuer)
                        and then (Has_Bad_Ext_Content (Issuer)
                                  or else Has_Bad_DER (Issuer)
                                  or else (not Has_Permitted_Subtrees (Issuer)
                                           and then not Has_Excluded_Subtrees (Issuer))))
                   and then NC_Subtrees_Valid (Issuer_DER, Issuer));

   ----------------------------------------------------------------------------
   --  Structural validation getters
   ----------------------------------------------------------------------------

   --  True if the cert contains a critical extension we don't understand.
   --  RFC 5280: MUST reject certs with unrecognized critical extensions.
   function Has_Unknown_Critical_Extension (Cert : Certificate) return Boolean;
   --  True if the cert carries a critical policy extension (certificatePolicies,
   --  policyMappings, policyConstraints, or inhibitAnyPolicy) that this
   --  validator does not enforce in path validation (RFC 5280 §4.2).
   function Has_Unhandled_Critical_Policy (Cert : Certificate) return Boolean;
   function Has_Duplicate_Extension (Cert : Certificate) return Boolean;
   function Has_Extensions (Cert : Certificate) return Boolean;
   function Sig_Algorithm_2 (Cert : Certificate) return Algorithm_ID;
   function Is_Key_Usage_Critical (Cert : Certificate) return Boolean;
   function Is_Basic_Constraints_Critical (Cert : Certificate) return Boolean;
   function Has_Key_Cert_Sign_Without_CA (Cert : Certificate) return Boolean;

   --  RFC 5280 §4.2: Extension criticality enforcement
   function Has_Bad_Extension_Criticality (Cert : Certificate) return Boolean;
   --  RFC 5280 §4.1.2.2: Serial number validation
   function Has_Bad_Serial (Cert : Certificate) return Boolean;
   --  RFC 5280 §4.1.2.5: Time format validation
   function Has_Bad_Time_Format (Cert : Certificate) return Boolean;

   --  RFC 5280 §4.2.1.6: SAN must not be malformed (empty or blank DNS)
   function Has_Bad_SAN (Cert : Certificate) return Boolean;
   --  RFC 5280 §4.2.1.3: Key Usage must have at least one bit set
   --  RFC 9881 Section 5: ML-DSA subject public keys MUST NOT assert
   --  keyEncipherment, dataEncipherment, keyAgreement, encipherOnly, or
   --  decipherOnly in Key Usage.
   function Has_Bad_MLDSA_Key_Usage (Cert : Certificate) return Boolean;

   function Has_Empty_Key_Usage_Value (Cert : Certificate) return Boolean;
   --  RFC 5280 §4.2.1.2: CA certs should have Subject Key ID
   function CA_Missing_Subject_Key_ID (Cert : Certificate) return Boolean;

   --  RFC 5280 §4.1.2.8: uniqueIDs only allowed in v2 and v3
   function Has_Unique_ID_Version_Error (Cert : Certificate) return Boolean;
   --  RFC 5280 §4.2.1.6: SAN must be critical when subject is empty
   function Has_SAN_Subject_Error (Cert : Certificate) return Boolean;

   --  RFC 5280 §4.2: Extension value content validation
   function Has_Bad_Ext_Content (Cert : Certificate) return Boolean;
   --  RFC 5280 §4.2.1.1: Public key structural validation
   function Has_Bad_PubKey (Cert : Certificate) return Boolean;
   --  RFC 5280 §4.2.1.1: AKID present but missing keyIdentifier
   function Has_AKID_Missing_Key_ID (Cert : Certificate) return Boolean;
   --  CABF 7.1.2.1.3: AKI contains authorityCertIssuer field
   function Has_AKID_Issuer (Cert : Certificate) return Boolean;

   --  RFC 5280 §4.2.1.10: NameConstraints presence and parsed subtrees
   function Has_Name_Constraints (Cert : Certificate) return Boolean;
   function Has_Permitted_Subtrees (Cert : Certificate) return Boolean;
   function Has_Excluded_Subtrees (Cert : Certificate) return Boolean;
   --  Executable RFC 5280 §4.2.1.10 structural check on every GeneralSubtree
   --  in S (SEQUENCE tag, valid GeneralName [0]..[8], 7-bit non-NUL ASCII
   --  IA5Strings, 8/32-byte iPAddress with contiguous mask, exact directoryName
   --  SEQUENCE, and no trailing minimum/maximum fields).
   function Valid_General_Subtrees
     (DER : Byte_Seq;
      S   : Span) return Boolean
   with Pre  => DER'First = 0 and DER'Last < N32'Last
                and Span_In_Range (S, DER'Last),
        Post => (if not S.Present then Valid_General_Subtrees'Result);
   function NC_Subtrees_Valid
     (DER  : Byte_Seq;
      Cert : Certificate) return Boolean
   with Pre => DER'First = 0 and DER'Last < N32'Last
               and Spans_Valid (Cert, DER'Last);
   --  Validate-once NameConstraints invariant established by X509.Parse and
   --  required as Pre by Satisfies_Name_Constraints so downstream evaluation
   --  relies on proof rather than redundant runtime subtree re-validation.
   --  Completed in the body (with Lemma_Name_Constraints_Vetted below) so
   --  downstream callers (e.g. SPARKTLS Pool_Entry predicates) do not import
   --  expanded NC subtree axioms into unrelated VCs.
   function Name_Constraints_Vetted
     (DER  : Byte_Seq;
      Cert : Certificate) return Boolean
   with Pre => DER'First = 0 and then DER'Last < N32'Last
               and then Spans_Valid (Cert, DER'Last);

   --  Always emit the ghost lemma stubs in libsparkx509 even when sparkx509
   --  is compiled without -gnata, so downstream crates built with -gnata can
   --  link against a release libsparkx509 without undefined ghost symbols.
   --  Postconditions remain governed by the caller/build Post policy, and
   --  callers built without -gnata still strip calls to these Ghost lemmas.
   pragma Assertion_Policy (Ghost => Check);

   procedure Lemma_Name_Constraints_Vetted
     (DER  : Byte_Seq;
      Cert : Certificate)
   with Ghost,
        Pre  => DER'First = 0 and then DER'Last < N32'Last
                and then Spans_Valid (Cert, DER'Last),
        Post => Name_Constraints_Vetted (DER, Cert) =
                  ((if not Has_Name_Constraints (Cert) then
                      not Has_Permitted_Subtrees (Cert)
                      and then not Has_Excluded_Subtrees (Cert))
                   and then
                   (if Has_Name_Constraints (Cert)
                       and then not Has_Bad_Ext_Content (Cert)
                       and then not Has_Bad_DER (Cert)
                    then (Has_Permitted_Subtrees (Cert)
                          or else Has_Excluded_Subtrees (Cert))
                         and then NC_Subtrees_Valid (DER, Cert)));

   --  Slice-free prefix variant for fixed-capacity certificate pools so record
   --  Type_Predicates do not embed dynamic array slices in Why3 axioms.
   function Name_Constraints_Vetted_In
     (Buf  : Byte_Seq;
      Len  : N32;
      Cert : Certificate) return Boolean
   with Pre => Buf'First = 0
               and then Buf'Last < N32'Last
               and then Len > 0
               and then Len - 1 <= Buf'Last
               and then Spans_Valid (Cert, Len - 1);

   procedure Lemma_Name_Constraints_Vetted_In
     (Buf  : Byte_Seq;
      Len  : N32;
      Cert : Certificate)
   with Ghost,
        Pre  => Buf'First = 0
                and then Buf'Last < N32'Last
                and then Len > 0
                and then Len - 1 <= Buf'Last
                and then Spans_Valid (Cert, Len - 1),
        Post => Name_Constraints_Vetted_In (Buf, Len, Cert)
                  = Name_Constraints_Vetted (Buf (0 .. Len - 1), Cert);
   --  RFC 5280 §4.2.1.10: NameConstraints on a non-CA cert
   function Has_Name_Constraints_NonCA (Cert : Certificate) return Boolean;
   --  RFC 5280 §4.2.1.10: NameConstraints is non-critical
   function Has_NC_Noncritical (Cert : Certificate) return Boolean;
   --  RFC 5280 §4.2.1.14: InhibitAnyPolicy with negative value
   function Has_Bad_Inhibit_Value (Cert : Certificate) return Boolean;

   --  RFC 5280 Appendix A / X.690: DER encoding violations
   function Has_Bad_DER (Cert : Certificate) return Boolean;
   --  RFC 5280 §4.2.1.4: Certificate policies validation
   function Has_Bad_Cert_Policy (Cert : Certificate) return Boolean;
   --  RFC 5280 §4.2.1.1: AKID issuer/serial both-or-neither
   function Has_Bad_AKID (Cert : Certificate) return Boolean;
   --  RFC 5280 §4.1.2.6: Subject encoding (no T61String, valid PrintableString)
   function Has_Bad_Subject_Encoding (Cert : Certificate) return Boolean;
   --  RFC 5280 §4.2.1.12: EKU valid OIDs
   function Has_Bad_EKU_Content (Cert : Certificate) return Boolean;
   --  RFC 5280 §4.2.1.13: CRL DP not reasons-only
   function Has_Bad_CRL_DP (Cert : Certificate) return Boolean;

   --  RFC 5280 §4.2.1.6: SAN critical with non-empty subject
   function Has_SAN_Critical_With_Subject (Cert : Certificate) return Boolean;
   --  RFC 5280 §4.1.2.1: v3 UniqueID present but no extensions
   function Has_V3_UniqueID_NoExts (Cert : Certificate) return Boolean;

   --  RFC 5280 §4.2.1.9: pathLen present but cA is FALSE
   function Has_Path_Len_Without_CA (Cert : Certificate) return Boolean;

   --  RFC 7633: TLS Feature extension lists status_request (5), so the
   --  cert commits to OCSP stapling and a client MUST fail the handshake
   --  when no stapled response arrives ("must-staple").
   function Must_Staple (Cert : Certificate) return Boolean;

   --  RFC 6960 §4.2.2.2.1: id-pkix-ocsp-nocheck extension is present,
   --  indicating an authorized OCSP responder cert does not need revocation
   --  checking for its lifetime.
   function Has_OCSP_NoCheck (Cert : Certificate) return Boolean;

   --  Comprehensive structural validation excluding only Bad_Serial
   --  (used for legacy trust anchors whose serial numbers pre-date RFC 5280
   --  4.1.2.2, without bypassing any other structural check).
   function Is_Structurally_Valid_Ignore_Serial
     (Cert : Certificate;
      Now  : Date_Time) return Boolean
   with Post =>
     (if Is_Structurally_Valid_Ignore_Serial'Result then
        Is_Valid (Cert)
        and not Has_Unknown_Critical_Extension (Cert)
        and Is_Date_Valid (Cert, Now)
        and Sig_Algorithm (Cert) /= Algo_Unknown
        and Is_Valid_Sig_Algorithm (Sig_Algorithm (Cert))
        and PK_Algorithm (Cert) /= Algo_Unknown
        and Is_Valid_PK_Algorithm (PK_Algorithm (Cert))
        and PK_Length (Cert) > 0
        and PK_Length (Cert) <= Max_PK_Bytes
        and Sig_Length (Cert) > 0
        and Sig_Length (Cert) <= Max_Sig_Bytes
        and TBS (Cert).Present
        and Serial (Cert).Present
        and Version (Cert) in 1 .. 3
        and (Version (Cert) >= 3 or else not Has_Extensions (Cert))
        and not Has_Duplicate_Extension (Cert)
        and Sig_Algorithm_2 (Cert) /= Algo_Unknown
        and Is_Valid_Sig_Algorithm (Sig_Algorithm_2 (Cert))
        and Sig_Algorithm (Cert) = Sig_Algorithm_2 (Cert)
        and Algorithms_Valid (Cert)
        and not Has_Key_Cert_Sign_Without_CA (Cert)
        and not Has_Bad_Extension_Criticality (Cert)
        and not Has_Bad_Time_Format (Cert)
        and not Has_Bad_SAN (Cert)
        and not Has_Empty_Key_Usage_Value (Cert)
        and not Has_Bad_MLDSA_Key_Usage (Cert)
        and not CA_Missing_Subject_Key_ID (Cert)
        and not Has_Unique_ID_Version_Error (Cert)
        and not Has_SAN_Subject_Error (Cert)
        and not Has_Bad_Ext_Content (Cert)
        and not Has_Bad_PubKey (Cert)
        and not Has_AKID_Missing_Key_ID (Cert)
        and not Has_Name_Constraints_NonCA (Cert)
        and not Has_Bad_Inhibit_Value (Cert)
        and not Has_Bad_DER (Cert)
        and not Has_Bad_Cert_Policy (Cert)
        and not Has_Bad_AKID (Cert)
        and not Has_Bad_Subject_Encoding (Cert)
        and not Has_Bad_EKU_Content (Cert)
        and not Has_Bad_CRL_DP (Cert)
        and not Has_SAN_Critical_With_Subject (Cert)
        and not Has_V3_UniqueID_NoExts (Cert)
        and not Has_Path_Len_Without_CA (Cert)
        and not Has_Unhandled_Critical_Policy (Cert));

   --  Comprehensive structural validation (everything except signature).
   --  The postcondition formally encodes RFC 5280 requirements:
   --  if True is returned, ALL of these conditions hold.
   function Is_Structurally_Valid
     (Cert : Certificate;
      Now  : Date_Time) return Boolean
   with Post =>
     (if Is_Structurally_Valid'Result then
        Is_Structurally_Valid_Ignore_Serial (Cert, Now)
        and not Has_Bad_Serial (Cert)
        --  RFC 5280 4.1: Must have parsed successfully
        and Is_Valid (Cert)
        --  RFC 5280 4.2: No unrecognized critical extensions
        and not Has_Unknown_Critical_Extension (Cert)
        --  RFC 5280 4.1.2.5: Must be within validity period
        and Is_Date_Valid (Cert, Now)
        --  Must have known signature algorithm
        and Sig_Algorithm (Cert) /= Algo_Unknown
        and Is_Valid_Sig_Algorithm (Sig_Algorithm (Cert))
        --  Must have known public key algorithm
        and PK_Algorithm (Cert) /= Algo_Unknown
        and Is_Valid_PK_Algorithm (PK_Algorithm (Cert))
        and PK_Length (Cert) > 0
        and PK_Length (Cert) <= Max_PK_Bytes
        and Sig_Length (Cert) > 0
        and Sig_Length (Cert) <= Max_Sig_Bytes
        --  Must have TBS data for signature verification
        and TBS (Cert).Present
        and Serial (Cert).Present
        --  RFC 5280 4.1.2.1: version in v1..v3 and v1/v2 certs must not have extensions
        and Version (Cert) in 1 .. 3
        and (Version (Cert) >= 3 or else not Has_Extensions (Cert))
        --  RFC 5280 4.2: No duplicate extensions
        and not Has_Duplicate_Extension (Cert)
        --  RFC 5280 4.1.1.2: TBS and outer sig algos must both be known and match
        and Sig_Algorithm_2 (Cert) /= Algo_Unknown
        and Is_Valid_Sig_Algorithm (Sig_Algorithm_2 (Cert))
        and Sig_Algorithm (Cert) = Sig_Algorithm_2 (Cert)
        and Algorithms_Valid (Cert)
        --  RFC 5280 4.2.1.3: keyCertSign requires CA
        and not Has_Key_Cert_Sign_Without_CA (Cert)
        --  RFC 5280 4.2: Extension criticality enforcement
        and not Has_Bad_Extension_Criticality (Cert)
        --  RFC 5280 4.1.2.5: Time format validation
        and not Has_Bad_Time_Format (Cert)
        --  RFC 5280 4.2.1.6: SAN must not be malformed
        and not Has_Bad_SAN (Cert)
        --  RFC 5280 4.2.1.3: Key Usage must have at least one bit set
        and not Has_Empty_Key_Usage_Value (Cert)
        --  RFC 9881 5: ML-DSA keys forbid encryption/key-agreement KeyUsage bits
        and not Has_Bad_MLDSA_Key_Usage (Cert)
        --  RFC 5280 4.2.1.2: CA certs should have Subject Key ID
        and not CA_Missing_Subject_Key_ID (Cert)
        --  RFC 5280 4.1.2.8: uniqueIDs only in v2/v3
        and not Has_Unique_ID_Version_Error (Cert)
        --  RFC 5280 4.2.1.6: SAN must be critical if subject empty
        and not Has_SAN_Subject_Error (Cert)
        --  RFC 5280 4.2: Extension value must not be empty
        and not Has_Bad_Ext_Content (Cert)
        --  RFC 5280 4.2.1.1: Public key must be structurally valid
        and not Has_Bad_PubKey (Cert)
        --  RFC 5280 4.2.1.1: AKID must contain keyIdentifier
        and not Has_AKID_Missing_Key_ID (Cert)
        --  RFC 5280 4.2.1.10: NameConstraints only on CA certs
        and not Has_Name_Constraints_NonCA (Cert)
        --  RFC 5280 4.2.1.14: InhibitAnyPolicy must not be negative
        and not Has_Bad_Inhibit_Value (Cert)
        --  RFC 5280 Appendix A / X.690: Valid DER encoding
        and not Has_Bad_DER (Cert)
        --  RFC 5280 4.2.1.4: Certificate policies
        and not Has_Bad_Cert_Policy (Cert)
        --  RFC 5280 4.2.1.1: AuthKeyID issuer/serial both or neither
        and not Has_Bad_AKID (Cert)
        --  RFC 5280 4.1.2.6: Subject encoding (no T61String, PrintableString valid)
        and not Has_Bad_Subject_Encoding (Cert)
        --  RFC 5280 4.2.1.12: EKU valid OIDs
        and not Has_Bad_EKU_Content (Cert)
        --  RFC 5280 4.2.1.13: CRL DP not reasons-only
        and not Has_Bad_CRL_DP (Cert)
        --  RFC 5280 4.2.1.6: SAN critical with non-empty subject
        and not Has_SAN_Critical_With_Subject (Cert)
        --  RFC 5280 4.1.2.1: v3 UniqueID without extensions
        and not Has_V3_UniqueID_NoExts (Cert)
        --  RFC 5280 4.2.1.9: pathLen requires cA=TRUE
        and not Has_Path_Len_Without_CA (Cert));

private

   type SAN_Array is array (1 .. Max_SANs) of Span;

   type Certificate is record
      Valid_Flag           : Boolean       := False;
      Cert_Version         : Natural       := 0;

      --  Name spans (offsets into DER)
      S_Issuer_CN          : Span;
      S_Issuer_Org         : Span;
      S_Issuer_Country     : Span;
      S_Subject_CN         : Span;
      S_Subject_Org        : Span;
      S_Subject_Country    : Span;

      --  Raw DN spans (for byte-level issuer/subject matching)
      S_Issuer_Raw         : Span;  --  full issuer SEQUENCE content
      S_Subject_Raw        : Span;  --  full subject SEQUENCE content

      --  Name constraints (from issuer's NameConstraints extension)
      S_Permitted_Subtrees : Span;  --  span of permittedSubtrees [0]
      S_Excluded_Subtrees  : Span;  --  span of excludedSubtrees [1]

      --  Serial number span
      S_Serial             : Span;

      --  TBS span
      S_TBS                : Span;

      --  Validity
      Validity_Not_Before  : Date_Time;
      Validity_Not_After   : Date_Time;

      --  Public key (copied into local buffer)
      PK_Algo              : Algorithm_ID  := Algo_Unknown;
      PK_Buf               : Byte_Seq (0 .. Max_PK_Bytes - 1) := (others => 0);
      PK_Buf_Len           : N32          := 0;
      PK_RSA_Exp           : Unsigned_32  := 0;

      --  Signature (copied into local buffer)
      Sig_Algo             : Algorithm_ID  := Algo_Unknown;
      Sig_Buf              : Byte_Seq (0 .. Max_Sig_Bytes - 1) := (others => 0);
      Sig_Buf_Len          : N32          := 0;

      --  Extensions
      Ext_Is_CA            : Boolean       := False;
      Ext_Has_Path_Len     : Boolean       := False;
      Ext_Path_Len         : Natural       := 0;
      Ext_Key_Usage        : Unsigned_16   := 0;
      Ext_Has_Key_Usage    : Boolean       := False;
      Ext_Key_Usage_Crit   : Boolean       := False;
      Ext_Basic_Crit       : Boolean       := False;
      Ext_Unknown_Critical : Boolean       := False;
      Unhandled_Crit_Policy : Boolean      := False;
      Ext_Duplicate        : Boolean       := False;
      Has_Extensions       : Boolean       := False;

      --  Second signature algorithm (after TBS, must match first)
      Sig_Algo_2           : Algorithm_ID  := Algo_Unknown;
      S_Auth_Key_ID        : Span;
      S_AKID_Serial        : Span;
      S_Subject_Key_ID     : Span;

      --  Subject Alternative Names (DNS)
      SANs                 : SAN_Array     := (others => (0, 0, False));
      SAN_Num              : Natural       := 0;
      SAN_Ext_Value        : Span          := (0, 0, False);
      --  Span of the full SAN extension SEQUENCE OF value in DER.
      --  Used by Matches_Hostname to iterate all SANs directly
      --  from DER when SAN_Num exceeds Max_SANs.
      SAN_Has_Email        : Boolean       := False;
      SAN_Has_Other_Name   : Boolean       := False;

      --  Subject Alternative Names (IP address: 4 bytes IPv4, 16 bytes IPv6)
      IP_SANs              : SAN_Array     := (others => (0, 0, False));
      IP_SAN_Num           : Natural       := 0;

      --  RFC 5280 validation flags
      Bad_Ext_Criticality  : Boolean       := False;
      Bad_Serial           : Boolean       := False;
      Bad_Time_Format      : Boolean       := False;
      Bad_SAN              : Boolean       := False;
      Empty_Key_Usage      : Boolean       := False;
      Has_Subject          : Boolean       := False;
      Has_Unique_ID        : Boolean       := False;
      SAN_Noncrit_Empty_Subj : Boolean     := False;
      Bad_Ext_Content      : Boolean       := False;
      Bad_PubKey           : Boolean       := False;
      AKID_Missing_Key_ID  : Boolean       := False;
      AKID_Has_Issuer      : Boolean       := False;
      Has_Name_Constraints : Boolean       := False;
      NC_Noncritical       : Boolean       := False;
      Bad_Inhibit_Value    : Boolean       := False;
      Bad_DER              : Boolean       := False;
      Bad_Cert_Policy      : Boolean       := False;
      Bad_AKID             : Boolean       := False;
      Bad_Subject_Encoding : Boolean       := False;
      Bad_EKU_Content      : Boolean       := False;
      Ext_Has_EKU          : Boolean       := False;
      EKU_Has_Any          : Boolean       := False;
      EKU_Has_Server_Auth  : Boolean       := False;
      EKU_Has_Client_Auth  : Boolean       := False;
      EKU_Has_OCSP_Signing : Boolean       := False;
      EKU_Has_Code_Signing : Boolean       := False;
      EKU_Has_Email_Protection : Boolean   := False;
      EKU_Has_Time_Stamping : Boolean      := False;
      EKU_Has_Precert_Signing : Boolean    := False;
      EKU_Is_Critical      : Boolean       := False;
      Bad_CRL_DP           : Boolean       := False;
      SAN_Critical_With_Subject : Boolean  := False;
      V3_UniqueID_NoExts   : Boolean       := False;
      Requires_Staple      : Boolean       := False;  --  RFC 7633
      Ext_OCSP_NoCheck     : Boolean       := False;  --  RFC 6960 4.2.2.2.1

      --  subjectPublicKey BIT STRING content span (see Subject_Public_Key_Bits)
      S_SPKI_Bits          : Span;
      --  cRLDistributionPoints extension value (see CRL_Distribution_Points)
      S_CRL_DP             : Span;
   end record;

   --  Private expression function completions (visible to child packages
   --  for proof purposes)
   function Spans_Valid
     (Cert     : Certificate;
      DER_Last : N32) return Boolean is
     (Span_In_Range (Cert.S_TBS, DER_Last)
      and then Span_In_Range (Cert.S_Serial, DER_Last)
      and then Span_In_Range (Cert.S_Issuer_CN, DER_Last)
      and then Span_In_Range (Cert.S_Issuer_Org, DER_Last)
      and then Span_In_Range (Cert.S_Issuer_Country, DER_Last)
      and then Span_In_Range (Cert.S_Subject_CN, DER_Last)
      and then Span_In_Range (Cert.S_Subject_Org, DER_Last)
      and then Span_In_Range (Cert.S_Subject_Country, DER_Last)
      and then Span_In_Range (Cert.S_Issuer_Raw, DER_Last)
      and then Span_In_Range (Cert.S_Subject_Raw, DER_Last)
      and then Span_In_Range (Cert.S_Auth_Key_ID, DER_Last)
      and then Span_In_Range (Cert.S_AKID_Serial, DER_Last)
      and then Span_In_Range (Cert.S_Subject_Key_ID, DER_Last)
      and then Span_In_Range (Cert.SAN_Ext_Value, DER_Last)
      and then Span_In_Range (Cert.S_SPKI_Bits, DER_Last)
      and then Span_In_Range (Cert.S_CRL_DP, DER_Last)
      and then Span_In_Range (Cert.S_Permitted_Subtrees, DER_Last)
      and then Span_In_Range (Cert.S_Excluded_Subtrees, DER_Last)
      and then (for all I in 1 .. Max_SANs =>
                  Span_In_Range (Cert.SANs (I), DER_Last))
      and then (for all I in 1 .. Max_SANs =>
                  Span_In_Range (Cert.IP_SANs (I), DER_Last)));

   function Is_Valid (Cert : Certificate) return Boolean is (Cert.Valid_Flag);
   function Issuer_Raw (Cert : Certificate) return Span is (Cert.S_Issuer_Raw);
   function Subject_Raw (Cert : Certificate) return Span is (Cert.S_Subject_Raw);
   function SAN_Count (Cert : Certificate) return Natural is (Cert.SAN_Num);
   function IP_SAN_Count (Cert : Certificate) return Natural is (Cert.IP_SAN_Num);
   function PK_Length (Cert : Certificate) return N32 is (Cert.PK_Buf_Len);
   function Sig_Length (Cert : Certificate) return N32 is (Cert.Sig_Buf_Len);
   function Not_Before (Cert : Certificate) return Date_Time is (Cert.Validity_Not_Before);
   function Not_After (Cert : Certificate) return Date_Time is (Cert.Validity_Not_After);
   function Has_Name_Constraints (Cert : Certificate) return Boolean is
     (Cert.Has_Name_Constraints);
   function Has_Permitted_Subtrees (Cert : Certificate) return Boolean is
     (Cert.S_Permitted_Subtrees.Present);
   function Has_Excluded_Subtrees (Cert : Certificate) return Boolean is
     (Cert.S_Excluded_Subtrees.Present);
   function Has_Bad_Ext_Content (Cert : Certificate) return Boolean is
     (Cert.Bad_Ext_Content);
   function Has_Bad_DER (Cert : Certificate) return Boolean is
     (Cert.Bad_DER);
   function PK_Algorithm (Cert : Certificate) return Algorithm_ID is
     (Cert.PK_Algo);
   function Sig_Algorithm (Cert : Certificate) return Algorithm_ID is
     (Cert.Sig_Algo);
   function Sig_Algorithm_2 (Cert : Certificate) return Algorithm_ID is
     (Cert.Sig_Algo_2);
   function Has_Unknown_Critical_Extension (Cert : Certificate) return Boolean is
     (Cert.Ext_Unknown_Critical);
   function Has_Unhandled_Critical_Policy (Cert : Certificate) return Boolean is
     (Cert.Unhandled_Crit_Policy);
   function NC_Subtrees_Valid (DER : Byte_Seq; Cert : Certificate) return Boolean is
     (Valid_General_Subtrees (DER, Cert.S_Permitted_Subtrees)
      and then Valid_General_Subtrees (DER, Cert.S_Excluded_Subtrees));

end X509;

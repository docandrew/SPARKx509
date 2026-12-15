--  X509.DER — Low-level ASN.1 DER parsing primitives
--
--  Tag constants, length parsing, OID matching, and skip helpers.
--  Used by X509.Parse and X509.Names.

package X509.DER with
   SPARK_Mode => On
is
   ----------------------------------------------------------------------------
   --  ASN.1 DER tag constants
   ----------------------------------------------------------------------------
   TAG_BOOLEAN     : constant Byte := 16#01#;
   TAG_INTEGER     : constant Byte := 16#02#;
   TAG_BITSTRING   : constant Byte := 16#03#;
   TAG_OCTETSTRING : constant Byte := 16#04#;
   TAG_NULL        : constant Byte := 16#05#;
   TAG_OID         : constant Byte := 16#06#;
   TAG_UTF8STRING  : constant Byte := 16#0C#;
   TAG_T61STRING   : constant Byte := 16#14#;
   TAG_PRINTSTRING : constant Byte := 16#13#;
   TAG_UTCTIME     : constant Byte := 16#17#;
   TAG_GENTIME     : constant Byte := 16#18#;
   TAG_SEQUENCE    : constant Byte := 16#30#;
   TAG_SET         : constant Byte := 16#31#;
   TAG_VERSION     : constant Byte := 16#A0#;
   TAG_EXTENSIONS  : constant Byte := 16#A3#;
   TAG_IA5STRING   : constant Byte := 16#16#;

   ----------------------------------------------------------------------------
   --  Bounds checking & DER canonicality predicates (X.690)
   ----------------------------------------------------------------------------

   function Can_Read
     (DER : Byte_Seq; Pos : N32; N : N32) return Boolean
   is (Pos >= DER'First and then Pos <= DER'Last
       and then N <= DER'Last - Pos + 1);

   --  Build a verified non-empty Span within DER'Range without forcing
   --  modular bitvector wrap-around reasoning at every caller site.
   function Make_Span
     (DER : Byte_Seq; First, Len : N32) return Span
   with Pre  => DER'Last < N32'Last
                and Len >= 1 and Can_Read (DER, First, Len),
        Post => Span_In_Range (Make_Span'Result, DER'Last)
                and Make_Span'Result.Present
                and Make_Span'Result.First = First
                and Make_Span'Result.Last = First + Len - 1;

   --  X.690 11.1: DER BOOLEAN MUST be 0x00 (FALSE) or 0xFF (TRUE).
   function Is_Canonical_DER_Boolean (B : Byte) return Boolean is
     (B = 16#00# or else B = 16#FF#);

   --  X.690 8.3.2: minimal two's-complement INTEGER content (no redundant
   --  leading 0x00 before < 0x80, or leading 0xFF before >= 0x80).
   function Is_Minimal_DER_Integer
     (DER : Byte_Seq; Start, Len : N32) return Boolean
   is
     (Len >= 1
      and then Can_Read (DER, Start, Len)
      and then
        (Len = 1
         or else not
           ((DER (Start) = 16#00# and then DER (Start + 1) < 16#80#)
            or else
            (DER (Start) = 16#FF# and then DER (Start + 1) >= 16#80#))))
   with Pre => DER'Last < N32'Last;

   --  X.690 8.6 / 11.2: valid BIT STRING content (unused-bits byte + data).
   function Is_Valid_DER_BitString_Content
     (DER : Byte_Seq; Start, Len : N32) return Boolean
   is
     (Len >= 1
      and then Can_Read (DER, Start, Len)
      and then DER (Start) <= 7
      and then
        (if Len = 1 then DER (Start) = 0
         else (DER (Start) = 0
               or else (DER (Start + Len - 1)
                        and (Shift_Left (1, Natural (DER (Start))) - 1)) = 0)))
   with Pre => DER'Last < N32'Last;

   --  X.690 8.19: canonical base-128 VLQ OID content (non-empty, no
   --  leading 0x80 subidentifier padding, final byte has MSB clear).
   function Is_Canonical_DER_OID
     (DER : Byte_Seq; Start, Len : N32) return Boolean
   with Pre  => DER'Last < N32'Last,
        Post => (if Is_Canonical_DER_OID'Result then
                   Len >= 1 and then Can_Read (DER, Start, Len)
                   and then DER (Start + Len - 1) < 16#80#);

   ----------------------------------------------------------------------------
   --  DER length and structure parsing
   ----------------------------------------------------------------------------

   procedure Parse_Length
     (DER : in     Byte_Seq;
      Pos : in out N32;
      Len :    out N32;
      OK  : in out Boolean)
   with Pre  => OK and Pos in DER'Range
                and DER'Last < N32'Last,
        Post => (if OK then
                   Pos > Pos'Old
                   and then Pos <= DER'Last + 1
                   and then Pos - Pos'Old in 1 .. 4
                   and then (if Pos - Pos'Old = 1 then Len < 128
                             elsif Pos - Pos'Old = 2 then Len in 128 .. 255
                             elsif Pos - Pos'Old = 3 then Len in 256 .. 65535
                             else Len >= 65536));

   procedure Parse_Sequence
     (DER : in     Byte_Seq;
      Pos : in out N32;
      Len :    out N32;
      OK  : in out Boolean)
   with Pre  => OK and Pos in DER'Range
                and DER'Last < N32'Last,
        Post => (if OK then Pos > Pos'Old and then Pos <= DER'Last + 1);

   procedure Parse_Explicit_Tag
     (DER      : in     Byte_Seq;
      Pos      : in out N32;
      Expected : in     Byte;
      Len      :    out N32;
      Found    :    out Boolean;
      OK       : in out Boolean)
   with Pre  => OK and Pos in DER'Range
                and DER'Last < N32'Last,
        Post => (if OK and Found then Pos > Pos'Old and then Pos <= DER'Last + 1
                 elsif not Found then Pos = Pos'Old);

   procedure Skip
     (DER : in     Byte_Seq;
      Pos : in out N32;
      Len : in     N32;
      OK  : in out Boolean)
   with Pre  => OK,
        Post => (if OK then
                   (if Len > 0 then Can_Read (DER, Pos'Old, Len)
                    and then Pos = Pos'Old + Len
                    else Pos = Pos'Old));

   procedure Skip_TLV
     (DER : in     Byte_Seq;
      Pos : in out N32;
      OK  : in out Boolean)
   with Pre  => OK and Pos in DER'Range
                and DER'Last < N32'Last,
        Post => (if OK then Pos > Pos'Old and then Pos <= DER'Last + 1);

   ----------------------------------------------------------------------------
   --  Byte copying
   ----------------------------------------------------------------------------

   procedure Copy_Bytes
     (DER    : in     Byte_Seq;
      Start  : in     N32;
      Len    : in     N32;
      Buf    :    out Byte_Seq;
      Copied :    out N32)
   with Pre => DER'Last < N32'Last and Buf'First = 0 and Buf'Last < N32'Last;

   ----------------------------------------------------------------------------
   --  OID constants
   ----------------------------------------------------------------------------

   --  Public key algorithms
   OID_RSA     : constant Byte_Seq (0 .. 8) :=
     (16#2A#, 16#86#, 16#48#, 16#86#, 16#F7#, 16#0D#, 16#01#, 16#01#, 16#01#);
   --  RFC 5480: id-ecPublicKey = 1.2.840.10045.2.1 (exact 7-byte OID)
   OID_EC      : constant Byte_Seq (0 .. 6) :=
     (16#2A#, 16#86#, 16#48#, 16#CE#, 16#3D#, 16#02#, 16#01#);
   OID_P256    : constant Byte_Seq (0 .. 7) :=
     (16#2A#, 16#86#, 16#48#, 16#CE#, 16#3D#, 16#03#, 16#01#, 16#07#);
   OID_P384    : constant Byte_Seq (0 .. 4) :=
     (16#2B#, 16#81#, 16#04#, 16#00#, 16#22#);
   OID_Ed25519 : constant Byte_Seq (0 .. 2) :=
     (16#2B#, 16#65#, 16#70#);

   --  RFC 9881 ML-DSA OIDs: 2.16.840.1.101.3.4.3.{17,18,19}
   OID_ML_DSA_44 : constant Byte_Seq (0 .. 8) :=
     (16#60#, 16#86#, 16#48#, 16#01#, 16#65#, 16#03#, 16#04#, 16#03#, 16#11#);
   OID_ML_DSA_65 : constant Byte_Seq (0 .. 8) :=
     (16#60#, 16#86#, 16#48#, 16#01#, 16#65#, 16#03#, 16#04#, 16#03#, 16#12#);
   OID_ML_DSA_87 : constant Byte_Seq (0 .. 8) :=
     (16#60#, 16#86#, 16#48#, 16#01#, 16#65#, 16#03#, 16#04#, 16#03#, 16#13#);

   --  Signature algorithms
   OID_SHA1_RSA     : constant Byte_Seq (0 .. 8) :=
     (16#2A#, 16#86#, 16#48#, 16#86#, 16#F7#, 16#0D#, 16#01#, 16#01#, 16#05#);
   OID_SHA256_RSA   : constant Byte_Seq (0 .. 8) :=
     (16#2A#, 16#86#, 16#48#, 16#86#, 16#F7#, 16#0D#, 16#01#, 16#01#, 16#0B#);
   OID_SHA384_RSA   : constant Byte_Seq (0 .. 8) :=
     (16#2A#, 16#86#, 16#48#, 16#86#, 16#F7#, 16#0D#, 16#01#, 16#01#, 16#0C#);
   OID_SHA512_RSA   : constant Byte_Seq (0 .. 8) :=
     (16#2A#, 16#86#, 16#48#, 16#86#, 16#F7#, 16#0D#, 16#01#, 16#01#, 16#0D#);
   OID_RSA_PSS      : constant Byte_Seq (0 .. 8) :=
     (16#2A#, 16#86#, 16#48#, 16#86#, 16#F7#, 16#0D#, 16#01#, 16#01#, 16#0A#);
   --  RFC 4055 / FIPS 180-4 hash & MGF1 OIDs for RSASSA-PSS-params
   OID_MGF1         : constant Byte_Seq (0 .. 8) :=
     (16#2A#, 16#86#, 16#48#, 16#86#, 16#F7#, 16#0D#, 16#01#, 16#01#, 16#08#);
   OID_SHA256       : constant Byte_Seq (0 .. 8) :=
     (16#60#, 16#86#, 16#48#, 16#01#, 16#65#, 16#03#, 16#04#, 16#02#, 16#01#);
   OID_SHA384       : constant Byte_Seq (0 .. 8) :=
     (16#60#, 16#86#, 16#48#, 16#01#, 16#65#, 16#03#, 16#04#, 16#02#, 16#02#);
   OID_SHA512       : constant Byte_Seq (0 .. 8) :=
     (16#60#, 16#86#, 16#48#, 16#01#, 16#65#, 16#03#, 16#04#, 16#02#, 16#03#);
   OID_ECDSA_SHA256 : constant Byte_Seq (0 .. 7) :=
     (16#2A#, 16#86#, 16#48#, 16#CE#, 16#3D#, 16#04#, 16#03#, 16#02#);
   OID_ECDSA_SHA384 : constant Byte_Seq (0 .. 7) :=
     (16#2A#, 16#86#, 16#48#, 16#CE#, 16#3D#, 16#04#, 16#03#, 16#03#);

   --  Name attributes
   OID_CN      : constant Byte_Seq (0 .. 2) := (16#55#, 16#04#, 16#03#);
   OID_ORG     : constant Byte_Seq (0 .. 2) := (16#55#, 16#04#, 16#0A#);
   OID_COUNTRY : constant Byte_Seq (0 .. 2) := (16#55#, 16#04#, 16#06#);

   --  Extensions
   OID_SAN          : constant Byte_Seq (0 .. 2) := (16#55#, 16#1D#, 16#11#);
   OID_BASIC        : constant Byte_Seq (0 .. 2) := (16#55#, 16#1D#, 16#13#);
   OID_KEY_USAGE    : constant Byte_Seq (0 .. 2) := (16#55#, 16#1D#, 16#0F#);
   OID_SKID         : constant Byte_Seq (0 .. 2) := (16#55#, 16#1D#, 16#0E#);
   OID_AKID         : constant Byte_Seq (0 .. 2) := (16#55#, 16#1D#, 16#23#);
   OID_INHIBIT      : constant Byte_Seq (0 .. 2) := (16#55#, 16#1D#, 16#36#);
   OID_NAME_CONS    : constant Byte_Seq (0 .. 2) := (16#55#, 16#1D#, 16#1E#);
   OID_POLICY_CONS  : constant Byte_Seq (0 .. 2) := (16#55#, 16#1D#, 16#24#);
   OID_POLICY_MAP   : constant Byte_Seq (0 .. 2) := (16#55#, 16#1D#, 16#21#);
   OID_CERT_POLICIES : constant Byte_Seq (0 .. 2) := (16#55#, 16#1D#, 16#20#);
   OID_EKU          : constant Byte_Seq (0 .. 2) := (16#55#, 16#1D#, 16#25#);
   OID_CRL_DP       : constant Byte_Seq (0 .. 2) := (16#55#, 16#1D#, 16#1F#);
   OID_CT_SCT_V     : constant Byte_Seq (0 .. 9) :=
     (16#2B#, 16#06#, 16#01#, 16#04#, 16#01#, 16#D6#, 16#79#,
      16#02#, 16#04#, 16#02#);
   OID_ANY_EKU      : constant Byte_Seq (0 .. 3) :=
     (16#55#, 16#1D#, 16#25#, 16#00#);
   OID_KP_SERVER_AUTH : constant Byte_Seq (0 .. 7) :=
     (16#2B#, 16#06#, 16#01#, 16#05#, 16#05#, 16#07#, 16#03#, 16#01#);
   OID_KP_CLIENT_AUTH : constant Byte_Seq (0 .. 7) :=
     (16#2B#, 16#06#, 16#01#, 16#05#, 16#05#, 16#07#, 16#03#, 16#02#);
   --  id-kp-codeSigning 1.3.6.1.5.5.7.3.3 (RFC 5280 4.2.1.12)
   OID_KP_CODE_SIGNING : constant Byte_Seq (0 .. 7) :=
     (16#2B#, 16#06#, 16#01#, 16#05#, 16#05#, 16#07#, 16#03#, 16#03#);
   --  id-kp-emailProtection 1.3.6.1.5.5.7.3.4 (RFC 5280 4.2.1.12)
   OID_KP_EMAIL_PROTECTION : constant Byte_Seq (0 .. 7) :=
     (16#2B#, 16#06#, 16#01#, 16#05#, 16#05#, 16#07#, 16#03#, 16#04#);
   --  id-kp-timeStamping 1.3.6.1.5.5.7.3.8 (RFC 5280 4.2.1.12)
   OID_KP_TIME_STAMPING : constant Byte_Seq (0 .. 7) :=
     (16#2B#, 16#06#, 16#01#, 16#05#, 16#05#, 16#07#, 16#03#, 16#08#);
   --  id-kp-OCSPSigning 1.3.6.1.5.5.7.3.9 (RFC 6960 4.2.2.2)
   OID_KP_OCSP_SIGNING : constant Byte_Seq (0 .. 7) :=
     (16#2B#, 16#06#, 16#01#, 16#05#, 16#05#, 16#07#, 16#03#, 16#09#);
   --  Precertificate Signing Certificate 1.3.6.1.4.1.11129.2.4.4
   --  (RFC 6962 3.1; forbidden in a subscriber EKU by CA/B Forum TLS BR
   --  7.1.2.7.10)
   OID_CT_PRECERT_SIGNING : constant Byte_Seq (0 .. 9) :=
     (16#2B#, 16#06#, 16#01#, 16#04#, 16#01#, 16#D6#, 16#79#,
      16#02#, 16#04#, 16#04#);
   --  id-pe-tlsfeature 1.3.6.1.5.5.7.1.24 (RFC 7633, "must-staple")
   OID_TLS_FEATURE : constant Byte_Seq (0 .. 7) :=
     (16#2B#, 16#06#, 16#01#, 16#05#, 16#05#, 16#07#, 16#01#, 16#18#);
   --  id-pkix-ocsp-nocheck 1.3.6.1.5.5.7.48.1.5 (RFC 6960 4.2.2.2.1)
   OID_OCSP_NOCHECK : constant Byte_Seq (0 .. 8) :=
     (16#2B#, 16#06#, 16#01#, 16#05#, 16#05#, 16#07#, 16#30#, 16#01#, 16#05#);
   OID_AIA          : constant Byte_Seq (0 .. 7) :=
     (16#2B#, 16#06#, 16#01#, 16#05#, 16#05#, 16#07#, 16#01#, 16#01#);
   OID_SIA          : constant Byte_Seq (0 .. 7) :=
     (16#2B#, 16#06#, 16#01#, 16#05#, 16#05#, 16#07#, 16#01#, 16#0B#);
   OID_SUBJ_DIR_ATTR : constant Byte_Seq (0 .. 2) :=
     (16#55#, 16#1D#, 16#09#);
   OID_ANY_POLICY   : constant Byte_Seq (0 .. 3) :=
     (16#55#, 16#1D#, 16#20#, 16#00#);
   OID_QT_CPS       : constant Byte_Seq (0 .. 7) :=
     (16#2B#, 16#06#, 16#01#, 16#05#, 16#05#, 16#07#, 16#02#, 16#01#);
   OID_QT_UNOTICE   : constant Byte_Seq (0 .. 7) :=
     (16#2B#, 16#06#, 16#01#, 16#05#, 16#05#, 16#07#, 16#02#, 16#02#);

   ----------------------------------------------------------------------------
   --  OID matching
   ----------------------------------------------------------------------------

   function OID_Match
     (DER    : Byte_Seq;
      Start  : N32;
      Len    : N32;
      Target : Byte_Seq) return Boolean
   with Pre => DER'Last < N32'Last and Target'First = 0
               and Target'Last < N32'Last;

   function OID_Prefix_Match
     (DER    : Byte_Seq;
      Start  : N32;
      Len    : N32;
      Prefix : Byte_Seq) return Boolean
   with Pre => DER'Last < N32'Last and Prefix'First = 0
               and Prefix'Last < N32'Last;

   procedure Parse_Algorithm_OID
     (DER  : in     Byte_Seq;
      Pos  : in out N32;
      Algo :    out Algorithm_ID;
      OK   : in out Boolean)
   with Pre => OK and Pos in DER'Range
               and DER'Last < N32'Last;

   --  X509-H4: Strict domain-separated algorithm OID parsers.
   --  Signature OIDs only (never matches public-key-only or curve OIDs).
   procedure Parse_Sig_Algorithm_OID
     (DER  : in     Byte_Seq;
      Pos  : in out N32;
      Algo :    out Algorithm_ID;
      OK   : in out Boolean)
   with Pre  => OK and Pos in DER'Range
                and DER'Last < N32'Last,
        Post => Algo = Algo_Unknown or else Is_Valid_Sig_Algorithm (Algo);

   --  SPKI algorithm OID only (RSA, Ed25519, ML-DSA, or exact id-ecPublicKey).
   --  Never accepts bare curve OIDs or signature OIDs.
   procedure Parse_SPKI_Algorithm_OID
     (DER          : in     Byte_Seq;
      Pos          : in out N32;
      Algo         :    out Algorithm_ID;
      Is_EC_PubKey :    out Boolean;
      OK           : in out Boolean)
   with Pre  => OK and Pos in DER'Range
                and DER'Last < N32'Last,
        Post => (if Is_EC_PubKey then
                   Algo = Algo_Unknown
                 else
                   (Algo = Algo_Unknown
                    or else (Is_Valid_PK_Algorithm (Algo)
                             and then Algo not in Algo_EC_P256 | Algo_EC_P384)));

   --  Named curve parameter OID following exact id-ecPublicKey.
   procedure Parse_EC_Curve_OID
     (DER   : in     Byte_Seq;
      Pos   : in out N32;
      Curve :    out Algorithm_ID;
      OK    : in out Boolean)
   with Pre  => OK and Pos in DER'Range
                and DER'Last < N32'Last,
        Post => Curve in Algo_Unknown | Algo_EC_P256 | Algo_EC_P384;

   --  Parse and validate RSASSA-PSS-params (RFC 4055 3.1 / RFC 5756 / RFC 8446)
   --  following OID_RSA_PSS inside an AlgorithmIdentifier. Requires matching
   --  SHA-256/384/512 hashAlgorithm and MGF1 hash, saltLength = digest length,
   --  optional trailerField = 1, and no trailing bytes. Rejects SHA-1 defaults.
   procedure Parse_RSA_PSS_Params
     (DER          : in     Byte_Seq;
      Pos          : in out N32;
      Alg_End      : in     N32;
      Algo         :    out Algorithm_ID;
      Valid_Params :    out Boolean)
   with Pre  => DER'Last < N32'Last
                and then DER'Length > 0
                and then Pos >= DER'First
                and then Alg_End <= DER'Last + 1
                and then Pos <= Alg_End,
        Post => Algo = Algo_Unknown or else Is_Valid_Sig_Algorithm (Algo);

   ----------------------------------------------------------------------------
   --  GeneralName tags (context-specific, RFC 5280 §4.2.1.6)
   ----------------------------------------------------------------------------
   GN_OTHER_NAME   : constant Byte := 16#A0#;  --  [0] constructed
   GN_RFC822_NAME  : constant Byte := 16#81#;  --  [1] IA5String (email)
   GN_DNS_NAME     : constant Byte := 16#82#;  --  [2] IA5String
   GN_X400_ADDRESS : constant Byte := 16#A3#;  --  [3] constructed (ORAddress SEQUENCE)
   GN_DIR_NAME     : constant Byte := 16#A4#;  --  [4] constructed
   GN_EDI_NAME     : constant Byte := 16#A5#;  --  [5] constructed
   GN_URI          : constant Byte := 16#86#;  --  [6] IA5String
   GN_IP_ADDRESS   : constant Byte := 16#87#;  --  [7] OCTET STRING
   GN_REGISTERED_ID : constant Byte := 16#88#; --  [8] OID

   ----------------------------------------------------------------------------
   --  NameConstraints tags (RFC 5280 §4.2.1.10)
   ----------------------------------------------------------------------------
   NC_PERMITTED     : constant Byte := 16#A0#;  --  [0] permittedSubtrees
   NC_EXCLUDED      : constant Byte := 16#A1#;  --  [1] excludedSubtrees

   ----------------------------------------------------------------------------
   --  AKID tags (context-specific, RFC 5280 §4.2.1.1)
   ----------------------------------------------------------------------------
   AKID_TAG_KEY_ID  : constant Byte := 16#80#;  --  [0] keyIdentifier
   AKID_TAG_ISSUER  : constant Byte := 16#A1#;  --  [1] authorityCertIssuer
   AKID_TAG_SERIAL  : constant Byte := 16#82#;  --  [2] authorityCertSerialNumber

   ----------------------------------------------------------------------------
   --  Character / byte helpers
   ----------------------------------------------------------------------------

   function Is_PrintableString_Char (B : Byte) return Boolean is
     (B in 16#20# | 16#27# | 16#28# .. 16#29# | 16#2B# .. 16#2F# |
          16#30# .. 16#39# | 16#3A# | 16#3D# | 16#3F# |
          16#41# .. 16#5A# | 16#61# .. 16#7A#);

   --  Case-insensitive lower-case for a DER byte (A-Z → a-z)
   function To_Lower (B : Byte) return Byte is
     (if B in 16#41# .. 16#5A# then B + 16#20# else B);

   --  Case-insensitive lower-case for a Character → Byte
   function Char_To_Lower (Ch : Character) return Byte is
     (if Ch in 'A' .. 'Z'
      then Byte (Character'Pos (Ch) - Character'Pos ('A') + 16#61#)
      else Byte (Character'Pos (Ch)));

   ----------------------------------------------------------------------------
   --  Span comparison
   ----------------------------------------------------------------------------

   --  Compare two spans in the same DER buffer byte-for-byte.
   --  Returns True if both present, same length, and identical content.
   function Spans_Equal
     (DER : Byte_Seq;
      A   : Span;
      B   : Span) return Boolean
   with Pre => DER'Last < N32'Last;

   ----------------------------------------------------------------------------
   --  Subtree walking
   ----------------------------------------------------------------------------

   --  Walk GeneralSubtree entries in a NameConstraints subtrees span.
   --  For each entry, calls Match with the GeneralName tag and the
   --  position/length of the GeneralName value.
   --  Returns True if Match returns True for any entry.
   --  Tag_Filter: only call Match for entries with this tag (0 = all).
   function Walk_Subtrees_Has_Tag
     (DER      : Byte_Seq;
      Subtrees : Span;
      Tag      : Byte) return Boolean
   with Pre => DER'Last < N32'Last;

end X509.DER;

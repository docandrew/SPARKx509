with X509.DER; use X509.DER;
with X509.Names;
with X509.Parser;

package body X509 with
   SPARK_Mode => On
is

   function Algorithms_Valid (Cert : Certificate) return Boolean is
     (Is_Valid_Sig_Algorithm (Cert.Sig_Algo)
      and then Is_Valid_Sig_Algorithm (Cert.Sig_Algo_2)
      and then Cert.Sig_Algo = Cert.Sig_Algo_2
      and then Is_Valid_PK_Algorithm (Cert.PK_Algo));

   function Is_Contiguous_Mask
     (DER   : Byte_Seq;
      First : N32;
      Len   : N32) return Boolean
   with Pre => DER'First = 0 and DER'Last < N32'Last
               and Len in 4 | 16
               and Can_Read (DER, First, Len)
   is
      Seen_Zero : Boolean := False;
   begin
      for I in 0 .. Len - 1 loop
         declare
            B : constant Byte := DER (First + I);
         begin
            for Bit in reverse 0 .. 7 loop
               if (Shift_Right (B, Bit) and 1) = 0 then
                  Seen_Zero := True;
               elsif Seen_Zero then
                  return False;
               end if;
            end loop;
         end;
      end loop;
      return True;
   end Is_Contiguous_Mask;

   function Valid_General_Subtrees
     (DER : Byte_Seq;
      S   : Span) return Boolean
   is
      P      : N32;
      GS_Len : N32;
      GS_End : N32;
      GN_Tag : Byte;
      GN_Len : N32;
      GN_End : N32;
      OK     : Boolean;
   begin
      if not S.Present then
         return True;
      end if;

      P := S.First;
      while P <= S.Last loop
         pragma Loop_Invariant (P >= S.First);
         pragma Loop_Variant (Increases => P);

         if DER (P) /= TAG_SEQUENCE then
            return False;
         end if;
         OK := True;
         Parse_Sequence (DER, P, GS_Len, OK);
         if not OK
           or else GS_Len = 0
           or else P > S.Last
           or else GS_Len > S.Last - P + 1
         then
            return False;
         end if;
         GS_End := P + GS_Len;

         --  First element: base GeneralName (RFC 5280 §4.2.1.6 tags [0]..[8])
         GN_Tag := DER (P);
         if GN_Tag not in 16#A0# | 16#81# | 16#82# | 16#A3# | 16#A4#
                        | 16#A5# | 16#86# | 16#87# | 16#88#
         then
            return False;
         end if;
         P := P + 1;
         if P >= GS_End then
            return False;
         end if;
         Parse_Length (DER, P, GN_Len, OK);
         if not OK or else GN_Len > GS_End - P then
            return False;
         end if;
         GN_End := P + GN_Len;

         --  RFC 5280 §4.2.1.10 + X.690 §11.5: minimum (DEFAULT 0) must be
         --  omitted in DER and maximum must be absent; nothing follows base.
         if GN_End /= GS_End then
            return False;
         end if;

         --  Type-specific content checks (canonical RFC 5280 §4.2.1.10 vetting)
         case GN_Tag is
            when 16#82# =>
               --  dNSName: non-empty 7-bit non-NUL ASCII, no leading/trailing
               --  '.', no '*', no empty labels ("..").
               if GN_Len = 0
                 or else P > DER'Last
                 or else DER (P) = 16#2E#
                 or else DER (GN_End - 1) = 16#2E#
               then
                  return False;
               end if;
               for I in P .. GN_End - 1 loop
                  pragma Loop_Invariant (I >= P and I < GN_End);
                  if DER (I) = 0 or else DER (I) > 127 or else DER (I) = 16#2A# then
                     return False;
                  end if;
                  if DER (I) = 16#2E# and then I > P
                    and then DER (I - 1) = 16#2E#
                  then
                     return False;
                  end if;
               end loop;
            when 16#81# =>
               --  rfc822Name: non-empty 7-bit non-NUL ASCII, not bare ".",
               --  no trailing ".", no "..", at most one "@"; if "@" present
               --  then non-empty local-part and non-empty domain not starting
               --  with ".".
               if GN_Len = 0
                 or else (GN_Len = 1 and then DER (P) = 16#2E#)
                 or else DER (GN_End - 1) = 16#2E#
               then
                  return False;
               end if;
               declare
                  At_Count : N32 := 0;
                  At_Pos   : N32 := P;
               begin
                  for I in P .. GN_End - 1 loop
                     pragma Loop_Invariant (I >= P and I < GN_End);
                     pragma Loop_Invariant (At_Pos >= P and At_Pos < GN_End);
                     pragma Loop_Invariant (At_Count <= I - P);
                     if DER (I) = 0 or else DER (I) > 127 then
                        return False;
                     end if;
                     if DER (I) = 16#2E# and then I > P
                       and then DER (I - 1) = 16#2E#
                     then
                        return False;
                     end if;
                     if DER (I) = 16#40# then
                        At_Count := At_Count + 1;
                        At_Pos := I;
                     end if;
                  end loop;
                  if At_Count > 1 then
                     return False;
                  end if;
                  if At_Count = 1 then
                     if At_Pos = P or else At_Pos = GN_End - 1
                       or else DER (At_Pos + 1) = 16#2E#
                     then
                        return False;
                     end if;
                  end if;
               end;
            when 16#86# =>
               --  URI constraint (RFC 5280 §4.2.1.10): MUST be a host or
               --  ".domain" DNS name only (no scheme/path/slash/backslash/colon,
               --  not bare ".", no trailing ".", no "..").
               if GN_Len = 0
                 or else (GN_Len = 1 and then DER (P) = 16#2E#)
                 or else DER (GN_End - 1) = 16#2E#
               then
                  return False;
               end if;
               for I in P .. GN_End - 1 loop
                  pragma Loop_Invariant (I >= P and I < GN_End);
                  declare
                     Ch : constant Byte := DER (I);
                  begin
                     if not (Ch in 16#41# .. 16#5A# | 16#61# .. 16#7A#
                                 | 16#30# .. 16#39# | 16#2D# | 16#2E#)
                     then
                        return False;
                     end if;
                     if Ch = 16#2E# and then I > P
                       and then DER (I - 1) = 16#2E#
                     then
                        return False;
                     end if;
                  end;
               end loop;
            when 16#87# =>
               --  iPAddress: 8 bytes (IPv4+mask) or 32 bytes (IPv6+mask)
               --  with contiguous leading-1s mask.
               if GN_Len /= 8 and then GN_Len /= 32 then
                  return False;
               end if;
               if not Is_Contiguous_Mask (DER, P + GN_Len / 2, GN_Len / 2) then
                  return False;
               end if;
            when 16#A4# =>
               --  directoryName [4] EXPLICIT Name (SEQUENCE)
               if GN_Len < 2 or else P > DER'Last or else DER (P) /= TAG_SEQUENCE then
                  return False;
               end if;
               declare
                  Dir_P   : N32 := P;
                  Dir_Len : N32;
                  Dir_OK  : Boolean := True;
               begin
                  Parse_Sequence (DER, Dir_P, Dir_Len, Dir_OK);
                  if not Dir_OK or else Dir_Len > GN_End - Dir_P
                    or else Dir_P + Dir_Len /= GN_End
                  then
                     return False;
                  end if;
               end;
            when 16#88# =>
               --  registeredID: canonical DER OID
               if GN_Len = 0 or else not Is_Canonical_DER_OID (DER, P, GN_Len) then
                  return False;
               end if;
            when others =>
               null;
         end case;

         P := GS_End;
      end loop;

      return True;
   end Valid_General_Subtrees;

   procedure Parse
     (DER  : in     Byte_Seq;
      Cert :    out Certificate;
      OK   :    out Boolean)
   is
   begin
      Parser.Parse_Certificate (DER, Cert, OK);
   end Parse;


   ----------------------------------------------------------------------------
   --  Getter implementations (expression functions)
   ----------------------------------------------------------------------------

   --  Is_Valid completed in x509.ads private section
   function Version    (Cert : Certificate) return Natural is (Cert.Cert_Version);

   function Issuer_CN       (Cert : Certificate) return Span is (Cert.S_Issuer_CN);
   function Issuer_Org      (Cert : Certificate) return Span is (Cert.S_Issuer_Org);
   function Issuer_Country  (Cert : Certificate) return Span is (Cert.S_Issuer_Country);

   function Subject_CN      (Cert : Certificate) return Span is (Cert.S_Subject_CN);
   function Subject_Org     (Cert : Certificate) return Span is (Cert.S_Subject_Org);
   function Subject_Country (Cert : Certificate) return Span is (Cert.S_Subject_Country);

   function Has_Issuer_CN   (Cert : Certificate) return Boolean is (Cert.S_Issuer_CN.Present);
   function Has_Subject_CN  (Cert : Certificate) return Boolean is (Cert.S_Subject_CN.Present);

   --  SAN_Count completed in x509.ads private section
   function SAN_DNS   (Cert : Certificate; Index : Positive) return Span is
     (Cert.SANs (Index));

   --  IP_SAN_Count completed in x509.ads private section
   function IP_SAN (Cert : Certificate; Index : Positive) return Span is
     (Cert.IP_SANs (Index));

   --  PK_Algorithm / PK_Length completed in x509.ads private section
   function PK_Data        (Cert : Certificate) return Byte_Seq is
     (Cert.PK_Buf (0 .. Cert.PK_Buf_Len - 1));
   function RSA_Exponent   (Cert : Certificate) return Unsigned_32 is (Cert.PK_RSA_Exp);

   --  Sig_Algorithm / Sig_Length completed in x509.ads private section
   function Sig_Data        (Cert : Certificate) return Byte_Seq is
     (Cert.Sig_Buf (0 .. Cert.Sig_Buf_Len - 1));

   function TBS (Cert : Certificate) return Span is (Cert.S_TBS);

   --  Not_Before / Not_After completed in x509.ads private section

   function Is_CA         (Cert : Certificate) return Boolean is (Cert.Ext_Is_CA);
   function Has_Path_Len_Constraint (Cert : Certificate) return Boolean is
     (Cert.Ext_Has_Path_Len);
   function Path_Len_Constraint (Cert : Certificate) return Natural is
     (Cert.Ext_Path_Len);
   function Has_Key_Usage (Cert : Certificate) return Boolean is (Cert.Ext_Has_Key_Usage);

   function KU_Digital_Signature (Cert : Certificate) return Boolean is
     ((Cert.Ext_Key_Usage and 16#8000#) /= 0);
   function KU_Key_Encipherment  (Cert : Certificate) return Boolean is
     ((Cert.Ext_Key_Usage and 16#2000#) /= 0);
   function KU_Key_Cert_Sign     (Cert : Certificate) return Boolean is
     ((Cert.Ext_Key_Usage and 16#0400#) /= 0);
   function KU_CRL_Sign          (Cert : Certificate) return Boolean is
     ((Cert.Ext_Key_Usage and 16#0200#) /= 0);

   --  RFC 9881 §5: ML-DSA keys may only assert digitalSignature (bit 0),
   --  nonRepudiation (bit 1), keyCertSign (bit 5), and cRLSign (bit 6)
   --  (= 16#C600#). Forbid all other bits (16#39FF# = not 16#C600#).
   function Has_Bad_MLDSA_Key_Usage (Cert : Certificate) return Boolean is
     (Is_Post_Quantum_Algorithm (PK_Algorithm (Cert))
      and then Cert.Ext_Has_Key_Usage
      and then (Cert.Ext_Key_Usage and 16#39FF#) /= 0);

   function Authority_Key_ID (Cert : Certificate) return Span is (Cert.S_Auth_Key_ID);
   function AKID_Serial (Cert : Certificate) return Span is (Cert.S_AKID_Serial);
   function Subject_Key_ID   (Cert : Certificate) return Span is (Cert.S_Subject_Key_ID);

   function Serial (Cert : Certificate) return Span is (Cert.S_Serial);

   ----------------------------------------------------------------------------
   --  Validation functions
   ----------------------------------------------------------------------------

   function Is_Date_Valid
     (Cert : Certificate;
      Now  : Date_Time) return Boolean
   is
   begin
      if not Cert.Valid_Flag then
         return False;
      end if;
      return DT_Before_Or_Equal (Cert.Validity_Not_Before, Now)
         and then DT_Before_Or_Equal (Now, Cert.Validity_Not_After);
   end Is_Date_Valid;


   function Matches_Hostname
     (Cert     : Certificate;
      DER      : Byte_Seq;
      Hostname : String) return Boolean
   is (Names.Matches_Hostname (Cert, DER, Hostname));

   function Is_Self_Issued
     (Cert : Certificate;
      DER  : Byte_Seq) return Boolean
   is (Names.Is_Self_Issued (Cert, DER));

   function AKI_Matches_SKI
     (Cert : Certificate;
      DER  : Byte_Seq) return Boolean
   is (Names.AKI_Matches_SKI (Cert, DER));

   function CN_In_SAN
     (Cert : Certificate;
      DER  : Byte_Seq) return Boolean
   is (Names.CN_In_SAN (Cert, DER));

   function Has_Duplicate_Extension (Cert : Certificate) return Boolean is
     (Cert.Ext_Duplicate);

   function Has_Extensions (Cert : Certificate) return Boolean is
     (Cert.Has_Extensions);

   function Is_Key_Usage_Critical (Cert : Certificate) return Boolean is
     (Cert.Ext_Key_Usage_Crit);

   function Is_Basic_Constraints_Critical (Cert : Certificate) return Boolean is
     (Cert.Ext_Basic_Crit);

   function Has_Key_Cert_Sign_Without_CA (Cert : Certificate) return Boolean is
     (Cert.Ext_Has_Key_Usage
      and then (Cert.Ext_Key_Usage and 16#0400#) /= 0
      and then not Cert.Ext_Is_CA);

   function Has_Bad_Extension_Criticality (Cert : Certificate) return Boolean is
     (Cert.Bad_Ext_Criticality);

   function Has_Bad_Serial (Cert : Certificate) return Boolean is
     (Cert.Bad_Serial);

   function Has_Bad_Time_Format (Cert : Certificate) return Boolean is
     (Cert.Bad_Time_Format);

   function Has_Bad_SAN (Cert : Certificate) return Boolean is
     (Cert.Bad_SAN);

   function Has_Empty_Key_Usage_Value (Cert : Certificate) return Boolean is
     (Cert.Ext_Has_Key_Usage and then Cert.Empty_Key_Usage);

   function CA_Missing_Subject_Key_ID (Cert : Certificate) return Boolean is
     (Cert.Ext_Is_CA and then not Cert.S_Subject_Key_ID.Present);

   function Has_Unique_ID_Version_Error (Cert : Certificate) return Boolean is
     (Cert.Has_Unique_ID and then Cert.Cert_Version < 2);

   function Has_SAN_Subject_Error (Cert : Certificate) return Boolean is
     (Cert.SAN_Noncrit_Empty_Subj);

   function Has_Bad_PubKey (Cert : Certificate) return Boolean is
     (Cert.Bad_PubKey);

   function Has_AKID_Missing_Key_ID (Cert : Certificate) return Boolean is
     (Cert.AKID_Missing_Key_ID);

   function Has_AKID_Issuer (Cert : Certificate) return Boolean is
     (Cert.AKID_Has_Issuer);

   function Has_Name_Constraints_NonCA (Cert : Certificate) return Boolean is
     (Cert.Has_Name_Constraints and then not Cert.Ext_Is_CA);

   function Has_NC_Noncritical (Cert : Certificate) return Boolean is
     (Cert.NC_Noncritical);

   function Has_Bad_Inhibit_Value (Cert : Certificate) return Boolean is
     (Cert.Bad_Inhibit_Value);

   function Has_Bad_Cert_Policy (Cert : Certificate) return Boolean is
     (Cert.Bad_Cert_Policy);

   function Has_Bad_AKID (Cert : Certificate) return Boolean is
     (Cert.Bad_AKID);

   function Has_Bad_Subject_Encoding (Cert : Certificate) return Boolean is
     (Cert.Bad_Subject_Encoding);

   function Has_Bad_EKU_Content (Cert : Certificate) return Boolean is
     (Cert.Bad_EKU_Content);

   function Has_Bad_CRL_DP (Cert : Certificate) return Boolean is
     (Cert.Bad_CRL_DP);

   function Has_SAN_Critical_With_Subject (Cert : Certificate) return Boolean is
     (Cert.SAN_Critical_With_Subject);

   function Has_V3_UniqueID_NoExts (Cert : Certificate) return Boolean is
     (Cert.V3_UniqueID_NoExts);

   function Has_Path_Len_Without_CA (Cert : Certificate) return Boolean is
     (Cert.Ext_Has_Path_Len and then not Cert.Ext_Is_CA);

   function Is_Structurally_Valid_Ignore_Serial
     (Cert : Certificate;
      Now  : Date_Time) return Boolean
   is
   begin
      --  Must have parsed successfully
      if not Cert.Valid_Flag then
         return False;
      end if;

      --  Must not have unrecognized critical extensions
      if Cert.Ext_Unknown_Critical or else Cert.Unhandled_Crit_Policy then
         return False;
      end if;

      --  Must be within validity period
      if not Is_Date_Valid (Cert, Now) then
         return False;
      end if;

      --  Must have a known signature algorithm
      if not Is_Valid_Sig_Algorithm (Cert.Sig_Algo) then
         return False;
      end if;

      --  Must have a known public key algorithm
      if not Is_Valid_PK_Algorithm (Cert.PK_Algo) then
         return False;
      end if;

      --  Must carry non-empty public key and signature buffers
      if Cert.PK_Buf_Len = 0 or else Cert.PK_Buf_Len > Max_PK_Bytes then
         return False;
      end if;
      if Cert.Sig_Buf_Len = 0 or else Cert.Sig_Buf_Len > Max_Sig_Bytes then
         return False;
      end if;

      --  Must have TBS and serial spans
      if not Cert.S_TBS.Present or else not Cert.S_Serial.Present then
         return False;
      end if;

      --  Version/extension consistency (RFC 5280 Section 4.1.2.1)
      --  Only v1..v3 exist; v1 and v2 certs MUST NOT have extensions
      if Cert.Cert_Version not in 1 .. 3 then
         return False;
      end if;
      if Cert.Cert_Version < 3 and then Cert.Has_Extensions then
         return False;
      end if;

      --  Duplicate extensions (RFC 5280 Section 4.2)
      if Cert.Ext_Duplicate then
         return False;
      end if;

      --  Signature algorithm (RFC 5280 Section 4.1.1.2)
      --  Both inner and outer must be recognized, and must match.
      --  Unknown algorithms can't be verified — reject.
      if not Is_Valid_Sig_Algorithm (Cert.Sig_Algo)
         or else not Is_Valid_Sig_Algorithm (Cert.Sig_Algo_2)
         or else Cert.Sig_Algo /= Cert.Sig_Algo_2
      then
         return False;
      end if;

      --  RFC 5280 §4.2.1.9: pathLen only when cA is TRUE
      if Cert.Ext_Has_Path_Len and then not Cert.Ext_Is_CA then
         return False;
      end if;

      --  keyCertSign in Key Usage requires CA (RFC 5280 Section 4.2.1.3)
      if Has_Key_Cert_Sign_Without_CA (Cert) then
         return False;
      end if;

      --  RFC 5280 §4.2: Extension criticality enforcement
      if Cert.Bad_Ext_Criticality then
         return False;
      end if;

      --  RFC 5280 §4.1.2.5: Time format validation
      if Cert.Bad_Time_Format then
         return False;
      end if;

      --  RFC 5280 §4.2.1.6: SAN must not be malformed
      if Cert.Bad_SAN then
         return False;
      end if;

      --  RFC 5280 §4.2.1.3: Key Usage must have at least one bit set
      if Cert.Ext_Has_Key_Usage and then Cert.Empty_Key_Usage then
         return False;
      end if;

      --  RFC 9881 §5: ML-DSA keys forbid encryption/key-agreement KeyUsage bits
      if Has_Bad_MLDSA_Key_Usage (Cert) then
         return False;
      end if;

      --  RFC 5280 §4.2.1.2: CA certs should have Subject Key ID
      if Cert.Ext_Is_CA and then not Cert.S_Subject_Key_ID.Present then
         return False;
      end if;

      --  RFC 5280 §4.1.2.8: uniqueIDs only in v2 and v3
      if Has_Unique_ID_Version_Error (Cert) then
         return False;
      end if;

      --  RFC 5280 §4.2.1.6: SAN must be critical if subject is empty
      if Has_SAN_Subject_Error (Cert) then
         return False;
      end if;

      --  RFC 5280 §4.2: Extension value must not be empty
      if Cert.Bad_Ext_Content then
         return False;
      end if;

      --  RFC 5280 §4.2.1.1: Public key must be structurally valid
      if Cert.Bad_PubKey then
         return False;
      end if;

      --  RFC 5280 §4.2.1.1: AKID must contain keyIdentifier
      if Cert.AKID_Missing_Key_ID then
         return False;
      end if;

      --  RFC 5280 §4.2.1.10: NameConstraints only on CA certs
      if Has_Name_Constraints_NonCA (Cert) then
         return False;
      end if;

      --  RFC 5280 §4.2.1.14: InhibitAnyPolicy must not be negative
      if Cert.Bad_Inhibit_Value then
         return False;
      end if;

      --  RFC 5280 Appendix A / X.690: Valid DER encoding
      if Cert.Bad_DER then
         return False;
      end if;

      --  RFC 5280 §4.2.1.4: Certificate policies
      if Cert.Bad_Cert_Policy then
         return False;
      end if;

      --  RFC 5280 §4.2.1.1: AuthKeyID issuer/serial both or neither
      if Cert.Bad_AKID then
         return False;
      end if;

      --  RFC 5280 §4.1.2.6: Subject encoding
      if Cert.Bad_Subject_Encoding then
         return False;
      end if;

      --  RFC 5280 §4.2.1.12: EKU valid OIDs
      if Cert.Bad_EKU_Content then
         return False;
      end if;

      --  RFC 5280 §4.2.1.13: CRL DP not reasons-only
      if Cert.Bad_CRL_DP then
         return False;
      end if;

      --  RFC 5280 §4.2.1.6: SAN critical with non-empty subject
      if Cert.SAN_Critical_With_Subject then
         return False;
      end if;

      --  RFC 5280 §4.1.2.1: v3 UniqueID without extensions
      if Cert.V3_UniqueID_NoExts then
         return False;
      end if;

      return True;
   end Is_Structurally_Valid_Ignore_Serial;

   function Is_Structurally_Valid
     (Cert : Certificate;
      Now  : Date_Time) return Boolean
   is
   begin
      return Is_Structurally_Valid_Ignore_Serial (Cert, Now)
        and then not Cert.Bad_Serial;
   end Is_Structurally_Valid;

   ----------------------------------------------------------------------------
   --  Chain validation functions
   ----------------------------------------------------------------------------


   function DN_Spans_Equal
     (A_DER : Byte_Seq;
      A     : Span;
      B_DER : Byte_Seq;
      B     : Span) return Boolean
   is (Names.DN_Spans_Equal (A_DER, A, B_DER, B));

   function Issuer_Matches
     (Cert       : Certificate;
      Cert_DER   : Byte_Seq;
      Issuer     : Certificate;
      Issuer_DER : Byte_Seq) return Boolean
   is (Names.Issuer_Matches (Cert, Cert_DER, Issuer, Issuer_DER));


   function Issuer_May_Sign (Issuer : Certificate) return Boolean is
   begin
      --  If issuer has no Key Usage extension, signing is implicitly allowed
      if not Issuer.Ext_Has_Key_Usage then
         return True;
      end if;
      --  keyCertSign bit (bit 5 from MSB = 0x0400 in our 16-bit representation)
      return (Issuer.Ext_Key_Usage and 16#0400#) /= 0;
   end Issuer_May_Sign;

   function Issuer_EKU_Allows_Signing
     (Issuer  : Certificate;
      Purpose : EKU_Purpose := EKU_Any_Purpose) return Boolean is
   begin
      --  No EKU means unrestricted
      if not Issuer.Ext_Has_EKU then
         return True;
      end if;
      --  anyExtendedKeyUsage allows everything
      if Issuer.EKU_Has_Any then
         return True;
      end if;
      --  RFC 5280 Section 4.2.1.12: If EKU is present on a CA cert,
      --  it constrains what the CA can sign. Google, Let's Encrypt,
      --  and other major CAs commonly include serverAuth/clientAuth on
      --  intermediates. The intermediate must carry the purpose the
      --  chain is validated for: a clientAuth-only intermediate does
      --  not sign server certificates, and vice versa.
      case Purpose is
         when EKU_Server_Auth  => return Issuer.EKU_Has_Server_Auth;
         when EKU_Client_Auth  => return Issuer.EKU_Has_Client_Auth;
         when EKU_Any_Purpose  =>
            return Issuer.EKU_Has_Server_Auth or else Issuer.EKU_Has_Client_Auth;
         when EKU_Code_Signing => return Issuer.EKU_Has_Code_Signing;
      end case;
   end Issuer_EKU_Allows_Signing;

   function Has_EKU_Server_Auth (Cert : Certificate) return Boolean is
     (Cert.EKU_Has_Server_Auth);

   function Has_EKU_Client_Auth (Cert : Certificate) return Boolean is
     (Cert.EKU_Has_Client_Auth);
   function Has_EKU_OCSP_Signing (Cert : Certificate) return Boolean is
     (Cert.EKU_Has_OCSP_Signing);
   function Has_EKU_Code_Signing (Cert : Certificate) return Boolean is
     (Cert.EKU_Has_Code_Signing);
   function Has_EKU_Email_Protection (Cert : Certificate) return Boolean is
     (Cert.EKU_Has_Email_Protection);
   function Has_EKU_Time_Stamping (Cert : Certificate) return Boolean is
     (Cert.EKU_Has_Time_Stamping);
   function Has_EKU_Precert_Signing (Cert : Certificate) return Boolean is
     (Cert.EKU_Has_Precert_Signing);
   function Must_Staple (Cert : Certificate) return Boolean is
     (Cert.Requires_Staple);
   function Has_OCSP_NoCheck (Cert : Certificate) return Boolean is
     (Cert.Ext_OCSP_NoCheck);
   function Subject_Public_Key_Bits (Cert : Certificate) return Span is
     (Cert.S_SPKI_Bits);
   --  Issuer_Raw and Subject_Raw completed in x509.ads private section
   function CRL_Distribution_Points (Cert : Certificate) return Span is
     (Cert.S_CRL_DP);

   function Has_EKU_Any_Purpose (Cert : Certificate) return Boolean is
     (Cert.EKU_Has_Any);

   function Has_EKU (Cert : Certificate) return Boolean is
     (Cert.Ext_Has_EKU);

   function Is_EKU_Critical (Cert : Certificate) return Boolean is
     (Cert.EKU_Is_Critical);


   function Name_Constraints_Vetted
     (DER  : Byte_Seq;
      Cert : Certificate) return Boolean
   is ((if not Cert.Has_Name_Constraints then
          not Cert.S_Permitted_Subtrees.Present
          and then not Cert.S_Excluded_Subtrees.Present)
       and then
       (if Cert.Has_Name_Constraints
           and then not Cert.Bad_Ext_Content
           and then not Cert.Bad_DER
        then (Cert.S_Permitted_Subtrees.Present
              or else Cert.S_Excluded_Subtrees.Present)
             and then NC_Subtrees_Valid (DER, Cert)));

   pragma Assertion_Policy (Ghost => Check);

   procedure Lemma_Name_Constraints_Vetted
     (DER  : Byte_Seq;
      Cert : Certificate)
   is
      pragma Unreferenced (DER, Cert);
   begin
      null;
   end Lemma_Name_Constraints_Vetted;

   function Name_Constraints_Vetted_In
     (Buf  : Byte_Seq;
      Len  : N32;
      Cert : Certificate) return Boolean
   is (Name_Constraints_Vetted (Buf (0 .. Len - 1), Cert));

   procedure Lemma_Name_Constraints_Vetted_In
     (Buf  : Byte_Seq;
      Len  : N32;
      Cert : Certificate)
   is
      pragma Unreferenced (Buf, Len, Cert);
   begin
      null;
   end Lemma_Name_Constraints_Vetted_In;

   function Satisfies_Name_Constraints
     (Cert           : Certificate;
      Cert_DER       : Byte_Seq;
      Issuer         : Certificate;
      Issuer_DER     : Byte_Seq;
      Force_Check_CN : Boolean := False) return Boolean
   is (Names.Satisfies_Name_Constraints
         (Cert, Cert_DER, Issuer, Issuer_DER, Force_Check_CN));


end X509;

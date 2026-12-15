--  Smoke test for X509.CRL and X509.OCSP against OpenSSL-generated
--  fixtures (see gen.sh). Usage: smoke_revocation <fixture-dir>

with Ada.Command_Line;
with Ada.Directories;
with Ada.Streams;
with Ada.Streams.Stream_IO;
with Ada.Text_IO;
with Interfaces;
with X509;
with X509.CRL;
with X509.DER_Ext;
with X509.OCSP;

procedure Smoke_Revocation is
   package CLI renames Ada.Command_Line;
   package SIO renames Ada.Streams.Stream_IO;
   use type Interfaces.Unsigned_32;
   use type Interfaces.Unsigned_8;
   use type X509.Algorithm_ID;
   use type X509.Byte_Seq;
   use type X509.OCSP.Response_Status;
   use type X509.OCSP.Cert_Status;
   use type X509.OCSP.Hash_Algorithm;
   use type X509.OCSP.Responder_ID_Kind;

   Failures : Natural := 0;

   procedure Check (Condition : Boolean; Name : String) is
   begin
      if Condition then
         Ada.Text_IO.Put_Line ("PASS: " & Name);
      else
         Ada.Text_IO.Put_Line ("FAIL: " & Name);
         Failures := Failures + 1;
      end if;
   end Check;

   Dir : constant String :=
     (if CLI.Argument_Count >= 1 then CLI.Argument (1) else "/tmp/sparkx509-revocation");

   function Load (Name : String) return X509.Byte_Seq is
      Path : constant String := Dir & "/" & Name;
      File : SIO.File_Type;
   begin
      SIO.Open (File, SIO.In_File, Path);
      declare
         Size : constant Natural := Natural (SIO.Size (File));
         Raw  : Ada.Streams.Stream_Element_Array
           (1 .. Ada.Streams.Stream_Element_Offset (Size));
         Last : Ada.Streams.Stream_Element_Offset;
         DER  : X509.Byte_Seq (0 .. X509.N32 (Size - 1));
      begin
         SIO.Read (File, Raw, Last);
         SIO.Close (File);
         for I in DER'Range loop
            DER (I) := X509.Byte (Raw (Ada.Streams.Stream_Element_Offset (I + 1)));
         end loop;
         return DER;
      end;
   end Load;

   --  Bytes of a span, as a zero-based sequence
   function Bytes (DER : X509.Byte_Seq; S : X509.Span) return X509.Byte_Seq is
      R : X509.Byte_Seq (0 .. X509.Span_Length (S) - 1);
   begin
      for I in R'Range loop
         R (I) := DER (S.First + I);
      end loop;
      return R;
   end Bytes;

   Serial_Good    : constant X509.Byte_Seq (0 .. 1) := (16#10#, 16#00#);
   Serial_Revoked : constant X509.Byte_Seq (0 .. 1) := (16#10#, 16#01#);

   ----------------------------------------------------------------------------
   --  Certificates: the new getters
   ----------------------------------------------------------------------------
   procedure Test_Certs is
      CA_DER  : constant X509.Byte_Seq := Load ("ca.der");
      Good    : constant X509.Byte_Seq := Load ("good.der");
      Staple  : constant X509.Byte_Seq := Load ("staple.der");
      Resp    : constant X509.Byte_Seq := Load ("ocsp.der");
      Revoked : constant X509.Byte_Seq := Load ("revoked.der");
      CA, G, S, R, RV : X509.Certificate;
      OK : Boolean;
   begin
      X509.Parse (CA_DER, CA, OK);  Check (OK, "cert: ca parses");
      X509.Parse (Good, G, OK);     Check (OK, "cert: good parses");
      X509.Parse (Staple, S, OK);   Check (OK, "cert: staple parses");
      X509.Parse (Resp, R, OK);     Check (OK, "cert: ocsp responder parses");
      X509.Parse (Revoked, RV, OK); Check (OK, "cert: revoked parses");

      Check (X509.Must_Staple (S), "cert: TLS Feature status_request => Must_Staple");
      Check (not X509.Must_Staple (G), "cert: plain leaf is not Must_Staple");
      Check (X509.Has_EKU_OCSP_Signing (R), "cert: responder has id-kp-OCSPSigning");
      Check (not X509.Has_EKU_OCSP_Signing (G), "cert: leaf lacks id-kp-OCSPSigning");
      Check (not X509.Has_EKU_OCSP_Signing (CA), "cert: CA lacks id-kp-OCSPSigning");
      Check (X509.Has_OCSP_NoCheck (R), "cert: responder has id-pkix-ocsp-nocheck");
      Check (not X509.Has_OCSP_NoCheck (G), "cert: leaf lacks id-pkix-ocsp-nocheck");

      declare
         B : constant X509.Span := X509.Subject_Public_Key_Bits (CA);
      begin
         Check (B.Present and then B.Last <= CA_DER'Last, "cert: SPKI bits span present");
         --  RSA: BIT STRING content is the RSAPublicKey SEQUENCE
         Check (B.Present and then CA_DER (B.First) = 16#30#, "cert: RSA SPKI bits start with SEQUENCE");
         Check (X509.Span_Length (B) > 256, "cert: RSA-2048 SPKI bits > 256 bytes");
      end;
      declare
         B : constant X509.Span := X509.Subject_Public_Key_Bits (S);
      begin
         --  EC P-256: uncompressed point 04 || X || Y = 65 bytes
         Check (B.Present and then X509.Span_Length (B) = 65
                and then Staple (B.First) = 16#04#, "cert: EC SPKI bits are the 65-byte point");
      end;
      Check (X509.Subject_Raw (CA).Present and X509.Issuer_Raw (G).Present, "cert: raw name spans present");
      Check (Bytes (CA_DER, X509.Subject_Raw (CA)) = Bytes (Good, X509.Issuer_Raw (G)),
             "cert: leaf issuer raw == CA subject raw");
      Check (Bytes (Good, X509.Serial (G)) = Serial_Good, "cert: good serial = 0x1000");
      Check (Bytes (Revoked, X509.Serial (RV)) = Serial_Revoked, "cert: revoked serial = 0x1001");
   end Test_Certs;

   ----------------------------------------------------------------------------
   --  CRL
   ----------------------------------------------------------------------------
   procedure Test_CRL is
      DER : constant X509.Byte_Seq := Load ("crl.der");
      V   : X509.CRL.CRL_View;
      OK  : Boolean;
   begin
      X509.CRL.Parse (DER, V, OK);
      Check (OK, "crl: parses");
      if not OK then return; end if;
      Check (X509.CRL.Version (V) = 2, "crl: version 2");
      Check (X509.CRL.TBS (V).Present and then DER (X509.CRL.TBS (V).First) = 16#30#, "crl: TBS span at SEQUENCE");
      Check (X509.CRL.Issuer_Raw (V).Present, "crl: issuer raw present");
      Check (X509.CRL.This_Update (V).Year = 2026, "crl: thisUpdate year");
      Check (X509.CRL.Has_Next_Update (V), "crl: has nextUpdate");
      Check (X509.DT_Before (X509.CRL.This_Update (V), X509.CRL.Next_Update (V)), "crl: thisUpdate < nextUpdate");
      Check (X509.CRL.Sig_Algorithm (V) = X509.Algo_RSA_PKCS1_SHA256, "crl: inner sig algo sha256WithRSA");
      Check (X509.CRL.Sig_Algorithm_2 (V) = X509.CRL.Sig_Algorithm (V), "crl: outer sig algo matches");
      Check (X509.CRL.Sig_Length (V) = 256, "crl: RSA-2048 signature length");
      Check (X509.CRL.Revoked_Count (V) = 1, "crl: one revoked entry");
      Check (X509.Span_Length (X509.CRL.Authority_Key_ID (V)) = 20, "crl: AKID keyIdentifier 20 bytes");
      Check (X509.CRL.Has_CRL_Number (V), "crl: has cRLNumber");
      Check (not X509.CRL.Is_Delta_CRL (V), "crl: not delta");
      Check (not X509.CRL.Has_IDP (V), "crl: no IDP");
      Check (not X509.CRL.Has_Unknown_Critical_Extension (V), "crl: no unknown critical ext");
      Check (not X509.CRL.Has_Critical_Entry_Extension (V), "crl: no critical entry ext");

      declare
         Found : Boolean; When_R : X509.Date_Time; Has_R : Boolean; Reason : Natural;
      begin
         X509.CRL.Lookup (DER, V, Serial_Revoked, Found, When_R, Has_R, Reason);
         Check (Found, "crl: lookup 0x1001 found");
         Check (Found and then When_R.Year = 2026, "crl: revocation date parsed");
         Check (Has_R and then Reason = 1, "crl: reasonCode keyCompromise (1)");
         X509.CRL.Lookup (DER, V, Serial_Good, Found, When_R, Has_R, Reason);
         Check (not Found, "crl: lookup 0x1000 not found");
      end;

      --  Truncated / corrupted input must fail cleanly
      declare
         T  : constant X509.Byte_Seq := DER (0 .. DER'Last - 1);
         V2 : X509.CRL.CRL_View;
      begin
         X509.CRL.Parse (T, V2, OK);
         Check (not OK, "crl: truncated by one byte rejected");
      end;
      declare
         C  : X509.Byte_Seq := DER;
         V2 : X509.CRL.CRL_View;
      begin
         C (C'Last) := C (C'Last) xor 16#FF#;  --  signature byte: still parses
         X509.CRL.Parse (C, V2, OK);
         Check (OK, "crl: flipped signature byte still parses (verify is the TLS layer's job)");
         C (1) := 16#84#;  --  nonsense length form
         X509.CRL.Parse (C, V2, OK);
         Check (not OK, "crl: bad length form rejected");
      end;
   end Test_CRL;

   procedure Test_Empty_CRL is
      DER : constant X509.Byte_Seq := Load ("crl_empty.der");
      V   : X509.CRL.CRL_View;
      OK  : Boolean;
      Found : Boolean; When_R : X509.Date_Time; Has_R : Boolean; Reason : Natural;
   begin
      X509.CRL.Parse (DER, V, OK);
      Check (OK, "crl_empty: parses");
      if not OK then return; end if;
      Check (X509.CRL.Revoked_Count (V) = 0, "crl_empty: zero entries");
      X509.CRL.Lookup (DER, V, Serial_Revoked, Found, When_R, Has_R, Reason);
      Check (not Found, "crl_empty: lookup not found");
   end Test_Empty_CRL;

   ----------------------------------------------------------------------------
   --  OCSP
   ----------------------------------------------------------------------------
   procedure Test_OCSP
     (Name      : String;
      Expect    : X509.OCSP.Cert_Status;
      Hash      : X509.OCSP.Hash_Algorithm;
      Serial    : X509.Byte_Seq;
      By_Key    : Boolean;
      Delegated : Boolean;
      Nonce     : Boolean)
   is
      DER : constant X509.Byte_Seq := Load (Name);
      V   : X509.OCSP.OCSP_View;
      OK  : Boolean;
   begin
      X509.OCSP.Parse (DER, V, OK);
      Check (OK, Name & ": parses");
      if not OK then return; end if;
      Check (X509.OCSP.Status (V) = X509.OCSP.Successful, Name & ": status successful");
      Check (X509.OCSP.Has_Basic_Response (V), Name & ": has basic response");
      Check (X509.OCSP.TBS (V).Present and then DER (X509.OCSP.TBS (V).First) = 16#30#,
             Name & ": TBS span at SEQUENCE");
      Check (X509.OCSP.Version (V) = 1, Name & ": version 1");
      Check (X509.OCSP.Responder_Kind (V) =
               (if By_Key then X509.OCSP.Responder_By_Key else X509.OCSP.Responder_By_Name),
             Name & ": responder id kind");
      Check (X509.OCSP.Responder_ID (V).Present, Name & ": responder id present");
      if By_Key then
         Check (X509.Span_Length (X509.OCSP.Responder_ID (V)) = 20, Name & ": byKey is 20 bytes");
      end if;
      Check (X509.OCSP.Produced_At (V).Year = 2026, Name & ": producedAt");
      Check (X509.OCSP.Sig_Algorithm (V) = X509.Algo_RSA_PKCS1_SHA256, Name & ": sig algo");
      Check (X509.OCSP.Sig_Length (V) = 256, Name & ": sig length 256");
      Check (X509.OCSP.Response_Count (V) = 1 and X509.OCSP.Total_Response_Count (V) = 1,
             Name & ": one single response");
      Check (X509.OCSP.Has_Nonce (V) = Nonce, Name & ": nonce presence");
      Check (not X509.OCSP.Has_Unknown_Critical_Extension (V), Name & ": no unknown critical");
      if X509.OCSP.Response_Count (V) >= 1 then
         declare
            R : constant X509.OCSP.Single_Response := X509.OCSP.Get_Response (V, 1);
         begin
            Check (R.Hash_Algo = Hash, Name & ": certid hash algo");
            Check (X509.Span_Length (R.S_Issuer_Name_Hash) = (if Hash = X509.OCSP.Hash_SHA1 then 20 else 32),
                   Name & ": issuerNameHash length");
            Check (X509.Span_Length (R.S_Issuer_Key_Hash) = (if Hash = X509.OCSP.Hash_SHA1 then 20 else 32),
                   Name & ": issuerKeyHash length");
            Check (Bytes (DER, R.S_Serial) = Serial, Name & ": serial");
            Check (R.Status = Expect, Name & ": cert status");
            Check (R.This_Update.Year = 2026, Name & ": thisUpdate");
            Check (R.Has_Next_Update and then X509.DT_Before (R.This_Update, R.Next_Update),
                   Name & ": nextUpdate after thisUpdate");
            if Expect = X509.OCSP.Status_Revoked then
               Check (R.Revocation_Time.Year = 2026, Name & ": revocationTime");
               Check (R.Has_Reason and then R.Reason = 1, Name & ": reason keyCompromise");
            end if;
            Check (not R.Unknown_Critical, Name & ": no unknown critical single ext");
         end;
      end if;
      --  OpenSSL embeds the signer cert; the delegated one must parse and carry the EKU
      Check (X509.OCSP.Embedded_Cert_Count (V) >= 1, Name & ": embedded cert present");
      if X509.OCSP.Embedded_Cert_Count (V) >= 1 then
         declare
            Sp : constant X509.Span := X509.OCSP.Embedded_Cert (V, 1);
            CD : constant X509.Byte_Seq := Bytes (DER, Sp);
            C  : X509.Certificate;
         begin
            X509.Parse (CD, C, OK);
            Check (OK, Name & ": embedded cert parses");
            Check (OK and then X509.Has_EKU_OCSP_Signing (C) = Delegated,
                   Name & ": embedded cert OCSPSigning EKU matches delegation");
         end;
      end if;
      declare
         T  : constant X509.Byte_Seq := DER (0 .. DER'Last - 1);
         V2 : X509.OCSP.OCSP_View;
      begin
         X509.OCSP.Parse (T, V2, OK);
         Check (not OK, Name & ": truncated rejected");
      end;
   end Test_OCSP;

   procedure Test_OCSP_Failure_Status is
      --  OCSPResponse { responseStatus unauthorized(6) }
      DER : constant X509.Byte_Seq (0 .. 4) := (16#30#, 16#03#, 16#0A#, 16#01#, 16#06#);
      V   : X509.OCSP.OCSP_View;
      OK  : Boolean;
   begin
      X509.OCSP.Parse (DER, V, OK);
      Check (OK, "ocsp unauthorized: parses");
      Check (OK and then X509.OCSP.Status (V) = X509.OCSP.Unauthorized, "ocsp unauthorized: status");
      Check (OK and then not X509.OCSP.Has_Basic_Response (V), "ocsp unauthorized: no basic response");
      --  successful(0) without responseBytes is inconsistent -> rejected
      declare
         Bad : constant X509.Byte_Seq (0 .. 4) := (16#30#, 16#03#, 16#0A#, 16#01#, 16#00#);
      begin
         X509.OCSP.Parse (Bad, V, OK);
         Check (not OK, "ocsp successful-without-body: rejected");
      end;
      --  RFC 5280 7.1 semantic DN_Spans_Equal: PrintableString vs UTF8String
      --  with case-folding and whitespace normalization.
      declare
         --  SET { SEQUENCE { OID 2.5.4.3 (CN), PrintableString "Test CA" } }
         DN_A : constant X509.Byte_Seq (0 .. 17) :=
           (16#31#, 16#10#,
            16#30#, 16#0E#,
            16#06#, 16#03#, 16#55#, 16#04#, 16#03#,
            16#13#, 16#07#, 16#54#, 16#65#, 16#73#, 16#74#, 16#20#, 16#43#, 16#41#);
         --  SET { SEQUENCE { OID 2.5.4.3 (CN), UTF8String "  test   ca " } }
         DN_B : constant X509.Byte_Seq (0 .. 22) :=
           (16#31#, 16#15#,
            16#30#, 16#13#,
            16#06#, 16#03#, 16#55#, 16#04#, 16#03#,
            16#0C#, 16#0C#,
            16#20#, 16#20#, 16#74#, 16#65#, 16#73#, 16#74#,
            16#20#, 16#20#, 16#20#, 16#63#, 16#61#, 16#20#);
         --  SET { SEQUENCE { OID 2.5.4.3 (CN), PrintableString "Other CA" } }
         DN_C : constant X509.Byte_Seq (0 .. 18) :=
           (16#31#, 16#11#,
            16#30#, 16#0F#,
            16#06#, 16#03#, 16#55#, 16#04#, 16#03#,
            16#13#, 16#08#, 16#4F#, 16#74#, 16#68#, 16#65#, 16#72#, 16#20#, 16#43#, 16#41#);
      begin
         Check (X509.DN_Spans_Equal (DN_A, (0, DN_A'Last, True),
                                     DN_B, (0, DN_B'Last, True)),
                "dn: PrintableString vs UTF8String case/space normalized equal");
         Check (not X509.DN_Spans_Equal (DN_A, (0, DN_A'Last, True),
                                         DN_C, (0, DN_C'Last, True)),
                "dn: distinct CN values not equal");
      end;

      --  RFC 5280 5.2: CRL with duplicate extension OID (two cRLNumber
      --  extensions) must be rejected by X509.CRL.Parse.
      declare
         --  Minimal v2 CRL with 1 cRLNumber extension vs 2 identical cRLNumber extensions.
         --  AlgId: sha256WithRSAEncryption (1.2.840.113549.1.1.11) + NULL = 15 bytes
         Alg : constant X509.Byte_Seq (0 .. 14) :=
           (16#30#, 16#0D#,
            16#06#, 16#09#, 16#2A#, 16#86#, 16#48#, 16#86#, 16#F7#, 16#0D#, 16#01#, 16#01#, 16#0B#,
            16#05#, 16#00#);
         --  Issuer: SEQUENCE { SET { SEQUENCE { OID CN, PrintableString "A" } } } = 14 bytes
         Iss : constant X509.Byte_Seq (0 .. 13) :=
           (16#30#, 16#0C#, 16#31#, 16#0A#, 16#30#, 16#08#,
            16#06#, 16#03#, 16#55#, 16#04#, 16#03#, 16#13#, 16#01#, 16#41#);
         --  thisUpdate & nextUpdate UTCTime: 260909000000Z, 260916000000Z (15 bytes each)
         T1 : constant X509.Byte_Seq (0 .. 14) :=
           (16#17#, 16#0D#,
            16#32#, 16#36#, 16#30#, 16#39#, 16#30#, 16#39#,
            16#30#, 16#30#, 16#30#, 16#30#, 16#30#, 16#30#, 16#5A#);
         T2 : constant X509.Byte_Seq (0 .. 14) :=
           (16#17#, 16#0D#,
            16#32#, 16#36#, 16#30#, 16#39#, 16#31#, 16#36#,
            16#30#, 16#30#, 16#30#, 16#30#, 16#30#, 16#30#, 16#5A#);
         --  Extension: cRLNumber (2.5.29.20 = 55 1D 14), value OCTET STRING { INTEGER 1 } = 12 bytes
         Ext : constant X509.Byte_Seq (0 .. 11) :=
           (16#30#, 16#0A#,
            16#06#, 16#03#, 16#55#, 16#1D#, 16#14#,
            16#04#, 16#03#, 16#02#, 16#01#, 16#01#);
         --  SigValue BIT STRING (unused=0, 4 dummy bytes) = 7 bytes
         Sig : constant X509.Byte_Seq (0 .. 6) :=
           (16#03#, 16#05#, 16#00#, 16#01#, 16#02#, 16#03#, 16#04#);

         function Make_CRL (Dup_Ext : Boolean) return X509.Byte_Seq is
            Exts_Body_Len : constant X509.N32 :=
              (if Dup_Ext then Ext'Length * 2 else Ext'Length);
            --  [0] EXPLICIT { SEQUENCE { Exts } }
            Exts_Tag_Len  : constant X509.N32 := 2 + 2 + Exts_Body_Len;
            --  Version (3 bytes: 02 01 01) + Alg (15) + Iss (14) + T1 (15) + T2 (15) + Exts_Tag
            TBS_Body_Len  : constant X509.N32 := 3 + Alg'Length + Iss'Length + T1'Length + T2'Length + Exts_Tag_Len;
            TBS_Len       : constant X509.N32 := 2 + TBS_Body_Len;
            Outer_Body    : constant X509.N32 := TBS_Len + Alg'Length + Sig'Length;
            Out_DER       : X509.Byte_Seq (0 .. 2 + Outer_Body - 1) := (others => 0);
            P             : X509.N32 := 0;
            procedure Put (B : X509.Byte_Seq) is
            begin
               for K in B'Range loop
                  Out_DER (P) := B (K);
                  P := P + 1;
               end loop;
            end Put;
         begin
            Put ((16#30#, X509.Byte (Outer_Body)));
            Put ((16#30#, X509.Byte (TBS_Body_Len)));
            Put ((16#02#, 16#01#, 16#01#));
            Put (Alg);
            Put (Iss);
            Put (T1);
            Put (T2);
            Put ((16#A0#, X509.Byte (2 + Exts_Body_Len)));
            Put ((16#30#, X509.Byte (Exts_Body_Len)));
            Put (Ext);
            if Dup_Ext then
               Put (Ext);
            end if;
            Put (Alg);
            Put (Sig);
            return Out_DER;
         end Make_CRL;

         V_One, V_Dup : X509.CRL.CRL_View;
         OK_One, OK_Dup : Boolean;
      begin
         X509.CRL.Parse (Make_CRL (False), V_One, OK_One);
         Check (OK_One, "crl: synthetic v2 CRL with single cRLNumber parses");
         X509.CRL.Parse (Make_CRL (True), V_Dup, OK_Dup);
         Check (not OK_Dup, "crl: duplicate extension OID rejected (RFC 5280 5.2)");

         --  Item 5 Red Tests: strict CRL v1 entry extensions, AlgId params/raw match, IDP tags
         declare
            function TLV_S (Tag : X509.Byte; B : X509.Byte_Seq) return X509.Byte_Seq is
            begin
               return (0 => Tag, 1 => X509.Byte (B'Length)) & B;
            end TLV_S;

            --  AlgorithmIdentifier variants
            Alg_SHA384 : constant X509.Byte_Seq :=
              (16#30#, 16#0D#,
               16#06#, 16#09#, 16#2A#, 16#86#, 16#48#, 16#86#, 16#F7#, 16#0D#, 16#01#, 16#01#, 16#0C#,
               16#05#, 16#00#);
            Alg_Trailing : constant X509.Byte_Seq :=
              (16#30#, 16#0F#,
               16#06#, 16#09#, 16#2A#, 16#86#, 16#48#, 16#86#, 16#F7#, 16#0D#, 16#01#, 16#01#, 16#0B#,
               16#05#, 16#00#, 16#05#, 16#00#);
            Alg_No_Null : constant X509.Byte_Seq :=
              (16#30#, 16#0B#,
               16#06#, 16#09#, 16#2A#, 16#86#, 16#48#, 16#86#, 16#F7#, 16#0D#, 16#01#, 16#01#, 16#0B#);
            --  Revoked entry WITH crlEntryExtensions (reasonCode = keyCompromise(1))
            Reason_Ext : constant X509.Byte_Seq :=
              (16#30#, 16#0A#,
               16#06#, 16#03#, 16#55#, 16#1D#, 16#15#,
               16#04#, 16#03#, 16#0A#, 16#01#, 16#01#);
            Rev_Entry_With_Ext : constant X509.Byte_Seq :=
              TLV_S (16#30#, (16#02#, 16#01#, 16#05#) & T1 & TLV_S (16#30#, Reason_Ext));
            Rev_List_With_Ext : constant X509.Byte_Seq :=
              TLV_S (16#30#, Rev_Entry_With_Ext);

            --  1) v1 CRL (no version field) carrying crlEntryExtensions
            TBS_V1_Ext : constant X509.Byte_Seq :=
              TLV_S (16#30#, Alg & Iss & T1 & T2 & Rev_List_With_Ext);
            CRL_V1_Ext : constant X509.Byte_Seq :=
              TLV_S (16#30#, TBS_V1_Ext & Alg & Sig);

            --  2) v2 CRL with mismatched inner (SHA256) vs outer (SHA384) AlgId
            TBS_V2_Base : constant X509.Byte_Seq :=
              TLV_S (16#30#, (16#02#, 16#01#, 16#01#) & Alg & Iss & T1 & T2
                     & TLV_S (16#A0#, TLV_S (16#30#, Ext)));
            CRL_Alg_Mismatch : constant X509.Byte_Seq :=
              TLV_S (16#30#, TBS_V2_Base & Alg_SHA384 & Sig);

            --  3) v2 CRL with trailing bytes in both inner & outer AlgId
            TBS_Alg_Trail : constant X509.Byte_Seq :=
              TLV_S (16#30#, (16#02#, 16#01#, 16#01#) & Alg_Trailing & Iss & T1 & T2
                     & TLV_S (16#A0#, TLV_S (16#30#, Ext)));
            CRL_Alg_Trail : constant X509.Byte_Seq :=
              TLV_S (16#30#, TBS_Alg_Trail & Alg_Trailing & Sig);

            --  4) v2 CRL with missing NULL parameter on sha256WithRSAEncryption
            TBS_Alg_NoNull : constant X509.Byte_Seq :=
              TLV_S (16#30#, (16#02#, 16#01#, 16#01#) & Alg_No_Null & Iss & T1 & T2
                     & TLV_S (16#A0#, TLV_S (16#30#, Ext)));
            CRL_Alg_NoNull : constant X509.Byte_Seq :=
              TLV_S (16#30#, TBS_Alg_NoNull & Alg_No_Null & Sig);

            --  5) v2 CRL with duplicate [1] onlyContainsUserCerts in IDP
            IDP_Dup_Val : constant X509.Byte_Seq :=
              (16#30#, 16#06#, 16#81#, 16#01#, 16#FF#, 16#81#, 16#01#, 16#FF#);
            IDP_Dup_Ext : constant X509.Byte_Seq :=
              TLV_S (16#30#, (16#06#, 16#03#, 16#55#, 16#1D#, 16#1C#)
                     & TLV_S (16#04#, IDP_Dup_Val));
            TBS_IDP_Dup : constant X509.Byte_Seq :=
              TLV_S (16#30#, (16#02#, 16#01#, 16#01#) & Alg & Iss & T1 & T2
                     & TLV_S (16#A0#, TLV_S (16#30#, Ext & IDP_Dup_Ext)));
            CRL_IDP_Dup : constant X509.Byte_Seq :=
              TLV_S (16#30#, TBS_IDP_Dup & Alg & Sig);

            VT : X509.CRL.CRL_View;
            OT : Boolean;
         begin
            X509.CRL.Parse (CRL_V1_Ext, VT, OT);
            Check (not OT, "Item5: v1 CRL with crlEntryExtensions rejected (RFC 5280 5.1.2.6)");
            X509.CRL.Parse (CRL_Alg_Mismatch, VT, OT);
            Check (not OT, "Item5: CRL with mismatched inner/outer AlgorithmIdentifier rejected");
            X509.CRL.Parse (CRL_Alg_Trail, VT, OT);
            Check (not OT, "Item5: CRL with trailing bytes in AlgorithmIdentifier rejected");
            X509.CRL.Parse (CRL_Alg_NoNull, VT, OT);
            Check (not OT, "Item5: CRL with missing NULL param on RSA AlgorithmIdentifier rejected");
            X509.CRL.Parse (CRL_IDP_Dup, VT, OT);
            Check (not OT, "Item5: CRL with duplicate IDP tags rejected");
         end;
      end;

      --  X509-H3: OCSP BasicOCSPResponse with > Max_Single_Responses (8)
      --  SingleResponses must fail closed rather than silently dropping
      --  entry #9 (e.g. a Status_Revoked entry shadowing an earlier Good).
      declare
         function DER_Len_Bytes (L : X509.N32) return X509.Byte_Seq is
         begin
            if L < 128 then
               return (0 => X509.Byte (L));
            elsif L < 256 then
               return (16#81#, X509.Byte (L));
            else
               return (16#82#, X509.Byte (L / 256), X509.Byte (L mod 256));
            end if;
         end DER_Len_Bytes;

         function TLV (Tag : X509.Byte; Body_Bytes : X509.Byte_Seq) return X509.Byte_Seq is
            LB : constant X509.Byte_Seq := DER_Len_Bytes (Body_Bytes'Length);
         begin
            return (0 => Tag) & LB & Body_Bytes;
         end TLV;

         --  CertID (SHA-1): AlgId + 20B nameHash + 20B keyHash + serial 0x1000
         SHA1_Alg : constant X509.Byte_Seq :=
           (16#30#, 16#09#,
            16#06#, 16#05#, 16#2B#, 16#0E#, 16#03#, 16#02#, 16#1A#,
            16#05#, 16#00#);
         Hash20 : constant X509.Byte_Seq (0 .. 19) := (others => 16#AA#);
         CertID : constant X509.Byte_Seq :=
           TLV (16#30#,
                SHA1_Alg
                & TLV (16#04#, Hash20)
                & TLV (16#04#, Hash20)
                & (16#02#, 16#02#, 16#10#, 16#00#));
         --  GeneralizedTime "20260909000000Z" (15 bytes)
         GenTime : constant X509.Byte_Seq :=
           (16#18#, 16#0F#,
            16#32#, 16#30#, 16#32#, 16#36#, 16#30#, 16#39#, 16#30#, 16#39#,
            16#30#, 16#30#, 16#30#, 16#30#, 16#30#, 16#30#, 16#5A#);
         --  SingleResponse: Good ([0] IMPLICIT NULL = 80 00)
         SR_Good : constant X509.Byte_Seq :=
           TLV (16#30#, CertID & (16#80#, 16#00#) & GenTime);
         --  SingleResponse: Revoked ([1] IMPLICIT RevokedInfo { GenTime })
         SR_Revoked : constant X509.Byte_Seq :=
           TLV (16#30#, CertID & TLV (16#A1#, GenTime) & GenTime);
         --  ResponderID byKey [2] EXPLICIT OCTET STRING (20B)
         Resp_ID : constant X509.Byte_Seq := TLV (16#A2#, TLV (16#04#, Hash20));
         --  OID id-pkix-ocsp-basic (1.3.6.1.5.5.7.48.1.1)
         OID_Basic : constant X509.Byte_Seq :=
           (16#06#, 16#09#, 16#2B#, 16#06#, 16#01#, 16#05#, 16#05#, 16#07#, 16#30#, 16#01#, 16#01#);
         Sig_Alg : constant X509.Byte_Seq :=
           (16#30#, 16#0D#,
            16#06#, 16#09#, 16#2A#, 16#86#, 16#48#, 16#86#, 16#F7#, 16#0D#, 16#01#, 16#01#, 16#0B#,
            16#05#, 16#00#);
         Sig_Bits : constant X509.Byte_Seq :=
           (16#03#, 16#05#, 16#00#, 16#01#, 16#02#, 16#03#, 16#04#);

         function Make_Multi_OCSP (Count : Positive) return X509.Byte_Seq is
            --  (Count - 1) Good entries followed by 1 Revoked entry
            Total_SR_Len : constant X509.N32 :=
              X509.N32 (Count - 1) * SR_Good'Length + SR_Revoked'Length;
            SRs : X509.Byte_Seq (0 .. Total_SR_Len - 1) := (others => 0);
            P   : X509.N32 := 0;
         begin
            for I in 1 .. Count - 1 loop
               for K in SR_Good'Range loop
                  SRs (P) := SR_Good (K);
                  P := P + 1;
               end loop;
            end loop;
            for K in SR_Revoked'Range loop
               SRs (P) := SR_Revoked (K);
               P := P + 1;
            end loop;
            declare
               TBS_Data : constant X509.Byte_Seq :=
                 TLV (16#30#, Resp_ID & GenTime & TLV (16#30#, SRs));
               Basic : constant X509.Byte_Seq :=
                 TLV (16#30#, TBS_Data & Sig_Alg & Sig_Bits);
               Resp_Bytes : constant X509.Byte_Seq :=
                 TLV (16#A0#, TLV (16#30#, OID_Basic & TLV (16#04#, Basic)));
            begin
               return TLV (16#30#, (16#0A#, 16#01#, 16#00#) & Resp_Bytes);
            end;
         end Make_Multi_OCSP;

         DER8 : constant X509.Byte_Seq := Make_Multi_OCSP (8);
         DER9 : constant X509.Byte_Seq := Make_Multi_OCSP (9);
         V8, V9 : X509.OCSP.OCSP_View;
         OK8, OK9 : Boolean;
      begin
         X509.OCSP.Parse (DER8, V8, OK8);
         Check (OK8 and then X509.OCSP.Response_Count (V8) = 8
                    and then X509.OCSP.Total_Response_Count (V8) = 8
                    and then X509.OCSP.Get_Response (V8, 8).Status = X509.OCSP.Status_Revoked,
                "ocsp: 8 SingleResponses (at cap) parses with entry #8 Revoked");
         X509.OCSP.Parse (DER9, V9, OK9);
         Check (not OK9,
                "ocsp (X509-H3): 9 SingleResponses (> Max_Single_Responses) fails closed");

         --  Item 6 Red Tests: strict OCSP status, CertID hashAlgorithm, BasicOCSPResponse sigAlgorithm
         declare
            --  1) Unused OCSPResponseStatus = 4 (RFC 6960 §4.2.1)
            Status_4 : constant X509.Byte_Seq (0 .. 4) :=
              (16#30#, 16#03#, 16#0A#, 16#01#, 16#04#);
            --  2) Out-of-range OCSPResponseStatus = 7
            Status_7 : constant X509.Byte_Seq (0 .. 4) :=
              (16#30#, 16#03#, 16#0A#, 16#01#, 16#07#);

            function Make_Custom_OCSP
              (Hash_Alg_TLV : X509.Byte_Seq;
               Sig_Alg_TLV  : X509.Byte_Seq) return X509.Byte_Seq
            is
               CID : constant X509.Byte_Seq :=
                 TLV (16#30#,
                      Hash_Alg_TLV
                      & TLV (16#04#, Hash20)
                      & TLV (16#04#, Hash20)
                      & (16#02#, 16#02#, 16#10#, 16#00#));
               SR : constant X509.Byte_Seq :=
                 TLV (16#30#, CID & (16#80#, 16#00#) & GenTime);
               TBS_D : constant X509.Byte_Seq :=
                 TLV (16#30#, Resp_ID & GenTime & TLV (16#30#, SR));
               Basic : constant X509.Byte_Seq :=
                 TLV (16#30#, TBS_D & Sig_Alg_TLV & Sig_Bits);
               RB : constant X509.Byte_Seq :=
                 TLV (16#A0#, TLV (16#30#, OID_Basic & TLV (16#04#, Basic)));
            begin
               return TLV (16#30#, (16#0A#, 16#01#, 16#00#) & RB);
            end Make_Custom_OCSP;

            --  Unknown hash OID 1.2.3.4 (2A 03 04) + NULL
            Unknown_Hash_Alg : constant X509.Byte_Seq :=
              (16#30#, 16#07#, 16#06#, 16#03#, 16#2A#, 16#03#, 16#04#, 16#05#, 16#00#);
            --  RSA SHA-256 missing required NULL parameter
            RSA_No_Null : constant X509.Byte_Seq :=
              (16#30#, 16#0B#,
               16#06#, 16#09#, 16#2A#, 16#86#, 16#48#, 16#86#, 16#F7#, 16#0D#, 16#01#, 16#01#, 16#0B#);
            --  RSA SHA-256 with trailing bytes
            RSA_Trailing : constant X509.Byte_Seq :=
              (16#30#, 16#0F#,
               16#06#, 16#09#, 16#2A#, 16#86#, 16#48#, 16#86#, 16#F7#, 16#0D#, 16#01#, 16#01#, 16#0B#,
               16#05#, 16#00#, 16#05#, 16#00#);

            VT : X509.OCSP.OCSP_View;
            OT : Boolean;
         begin
            X509.OCSP.Parse (Status_4, VT, OT);
            Check (not OT, "Item6: OCSP responseStatus=4 (unused) rejected");
            X509.OCSP.Parse (Status_7, VT, OT);
            Check (not OT, "Item6: OCSP responseStatus=7 (out of range) rejected");
            X509.OCSP.Parse (Make_Custom_OCSP (Unknown_Hash_Alg, Sig_Alg), VT, OT);
            Check (not OT, "Item6: OCSP CertID with unknown hashAlgorithm rejected");
            X509.OCSP.Parse (Make_Custom_OCSP (SHA1_Alg, RSA_No_Null), VT, OT);
            Check (not OT, "Item6: OCSP BasicOCSPResponse RSA sigAlg missing NULL rejected");
            X509.OCSP.Parse (Make_Custom_OCSP (SHA1_Alg, RSA_Trailing), VT, OT);
            Check (not OT, "Item6: OCSP BasicOCSPResponse sigAlg trailing bytes rejected");

            --  Round 6 Red Tests: X509-R6-M1 (DP_Name_Matches reasons/cRLIssuer/empty relative),
            --  CRL critical AKID / malformed reasonCode, OCSP explicit v1 / v2 / critical nonce
            declare
               --  DP_Name_Matches test: cert DistributionPoint has [0] fullName + [1] reasons
               DPN_URI : constant X509.Byte_Seq :=
                 TLV (16#A0#, (16#86#, 16#08#, 16#68#, 16#74#, 16#74#, 16#70#, 16#3A#, 16#2F#, 16#2F#, 16#61#));
               --  DistributionPoint ::= SEQUENCE { [0] DPN_URI, [1] reasons BIT STRING }
               CRL_DP_Reasons : constant X509.Byte_Seq :=
                 TLV (16#30#, TLV (16#30#, TLV (16#A0#, DPN_URI) & (16#81#, 16#02#, 16#07#, 16#80#)));
               --  DistributionPoint ::= SEQUENCE { [0] DPN_URI, [2] cRLIssuer }
               CRL_DP_Issuer : constant X509.Byte_Seq :=
                 TLV (16#30#, TLV (16#30#, TLV (16#A0#, DPN_URI) & (16#A2#, 16#04#, 16#82#, 16#02#, 16#61#, 16#62#)));
               --  Empty relative RDN [1] length 0 on both cert and IDP
               DPN_Empty_Rel : constant X509.Byte_Seq := (16#A1#, 16#00#);
               CRL_DP_Empty_Rel : constant X509.Byte_Seq :=
                 TLV (16#30#, TLV (16#30#, TLV (16#A0#, DPN_Empty_Rel)));
               Dummy_Iss : constant X509.Byte_Seq := (16#31#, 16#02#, 16#05#, 16#00#);
               Iss_Span : constant X509.Span := (First => 0, Last => Dummy_Iss'Last, Present => True);

               --  OCSP explicit v1 ([0] EXPLICIT INTEGER 0) and v2 ([0] EXPLICIT INTEGER 1)
               function Make_OCSP_With_Ver_And_Ext
                 (Ver_Prefix : X509.Byte_Seq;
                  Ext_Suffix : X509.Byte_Seq) return X509.Byte_Seq
               is
                  TBS_D : constant X509.Byte_Seq :=
                    TLV (16#30#, Ver_Prefix & Resp_ID & GenTime & TLV (16#30#, SR_Good) & Ext_Suffix);
                  Basic : constant X509.Byte_Seq :=
                    TLV (16#30#, TBS_D & Sig_Alg & Sig_Bits);
                  RB : constant X509.Byte_Seq :=
                    TLV (16#A0#, TLV (16#30#, OID_Basic & TLV (16#04#, Basic)));
               begin
                  return TLV (16#30#, (16#0A#, 16#01#, 16#00#) & RB);
               end Make_OCSP_With_Ver_And_Ext;

               Empty_B : constant X509.Byte_Seq (1 .. 0) := (others => 0);
               --  id-pkix-ocsp-nonce (1.3.6.1.5.5.7.48.1.2) marked CRITICAL
               Crit_Nonce_Ext : constant X509.Byte_Seq :=
                 TLV (16#A1#, TLV (16#30#,
                   TLV (16#30#,
                        (16#06#, 16#09#, 16#2B#, 16#06#, 16#01#, 16#05#, 16#05#, 16#07#, 16#30#, 16#01#, 16#02#,
                         16#01#, 16#01#, 16#FF#,
                         16#04#, 16#04#, 16#01#, 16#02#, 16#03#, 16#04#))));
               --  CRL with critical AKID (RFC 5280 5.2.1 MUST be non-critical)
               Iss_CRL : constant X509.Byte_Seq :=
                 (16#30#, 16#0D#, 16#31#, 16#0B#, 16#30#, 16#09#,
                  16#06#, 16#03#, 16#55#, 16#04#, 16#03#,
                  16#13#, 16#02#, 16#43#, 16#41#);
               T1_CRL : constant X509.Byte_Seq :=
                 (16#17#, 16#0D#,
                  16#32#, 16#36#, 16#30#, 16#31#, 16#30#, 16#31#,
                  16#30#, 16#30#, 16#30#, 16#30#, 16#30#, 16#30#, 16#5A#);
               T2_CRL : constant X509.Byte_Seq :=
                 (16#17#, 16#0D#,
                  16#32#, 16#37#, 16#30#, 16#31#, 16#30#, 16#31#,
                  16#30#, 16#30#, 16#30#, 16#30#, 16#30#, 16#30#, 16#5A#);
               CRLNum_Ext : constant X509.Byte_Seq :=
                 TLV (16#30#, (16#06#, 16#03#, 16#55#, 16#1D#, 16#14#) & TLV (16#04#, (16#02#, 16#01#, 16#01#)));
               Crit_AKID_Ext : constant X509.Byte_Seq :=
                 TLV (16#30#,
                      (16#06#, 16#03#, 16#55#, 16#1D#, 16#23#, 16#01#, 16#01#, 16#FF#)
                      & TLV (16#04#, (16#30#, 16#04#, 16#80#, 16#02#, 16#AA#, 16#BB#)));
               CRL_Crit_AKID : constant X509.Byte_Seq :=
                 TLV (16#30#,
                      TLV (16#30#, (16#02#, 16#01#, 16#01#) & Sig_Alg & Iss_CRL & T1_CRL & T2_CRL
                           & TLV (16#A0#, TLV (16#30#, CRLNum_Ext & Crit_AKID_Ext)))
                      & Sig_Alg & Sig_Bits);
               --  CRL with malformed reasonCode entry extension (value 7 = invalid)
               Bad_Reason_Entry : constant X509.Byte_Seq :=
                 TLV (16#30#,
                      (16#02#, 16#01#, 16#05#) & T1_CRL
                      & TLV (16#30#,
                             TLV (16#30#,
                                  (16#06#, 16#03#, 16#55#, 16#1D#, 16#15#)
                                  & TLV (16#04#, (16#0A#, 16#01#, 16#07#)))));
               CRL_Bad_Reason : constant X509.Byte_Seq :=
                 TLV (16#30#,
                      TLV (16#30#, (16#02#, 16#01#, 16#01#) & Sig_Alg & Iss_CRL & T1_CRL & T2_CRL
                           & TLV (16#30#, Bad_Reason_Entry)
                           & TLV (16#A0#, TLV (16#30#, CRLNum_Ext)))
                      & Sig_Alg & Sig_Bits);
               V_CRL : X509.CRL.CRL_View;
               OK_CRL : Boolean;
            begin
               Check (not X509.DER_Ext.DP_Name_Matches
                        (CRL_DP_Reasons,
                         (First => 0, Last => CRL_DP_Reasons'Last, Present => True),
                         Iss_Span,
                         DPN_URI,
                         (First => 0, Last => DPN_URI'Last, Present => True),
                         Iss_Span),
                      "X509-R6-M1a: DP_Name_Matches rejects DistributionPoint with [1] reasons");
               Check (not X509.DER_Ext.DP_Name_Matches
                        (CRL_DP_Issuer,
                         (First => 0, Last => CRL_DP_Issuer'Last, Present => True),
                         Iss_Span,
                         DPN_URI,
                         (First => 0, Last => DPN_URI'Last, Present => True),
                         Iss_Span),
                      "X509-R6-M1b: DP_Name_Matches rejects DistributionPoint with [2] cRLIssuer");
               Check (not X509.DER_Ext.DP_Name_Matches
                        (CRL_DP_Empty_Rel,
                         (First => 0, Last => CRL_DP_Empty_Rel'Last, Present => True),
                         Iss_Span,
                         DPN_Empty_Rel,
                         (First => 0, Last => DPN_Empty_Rel'Last, Present => True),
                         Iss_Span),
                      "X509-R6-M1c: DP_Name_Matches rejects empty nameRelativeToCRLIssuer");

               X509.OCSP.Parse (Make_OCSP_With_Ver_And_Ext ((16#A0#, 16#03#, 16#02#, 16#01#, 16#00#), Empty_B), VT, OT);
               Check (not OT, "X509-R6: OCSP explicit v1 version (DEFAULT) rejected");
               X509.OCSP.Parse (Make_OCSP_With_Ver_And_Ext ((16#A0#, 16#03#, 16#02#, 16#01#, 16#01#), Empty_B), VT, OT);
               Check (not OT, "X509-R6: OCSP v2 version rejected");
               X509.OCSP.Parse (Make_OCSP_With_Ver_And_Ext (Empty_B, Crit_Nonce_Ext), VT, OT);
               Check (not OT, "X509-R6: OCSP critical id-pkix-ocsp-nonce rejected");

               X509.CRL.Parse (CRL_Crit_AKID, V_CRL, OK_CRL);
               Check (not OK_CRL or else X509.CRL.Has_Bad_Extension (V_CRL),
                      "X509-R6: CRL with critical AKID flagged/rejected");
               X509.CRL.Parse (CRL_Bad_Reason, V_CRL, OK_CRL);
               Check (not OK_CRL,
                      "X509-R6: CRL with invalid reasonCode=7 rejected");
            end;
         end;
      end;
   end Test_OCSP_Failure_Status;

begin
   if not Ada.Directories.Exists (Dir & "/crl.der") then
      Ada.Text_IO.Put_Line ("usage: smoke_revocation <fixture-dir>  (run gen.sh first)");
      CLI.Set_Exit_Status (CLI.Failure);
      return;
   end if;

   Test_Certs;
   Test_CRL;
   Test_Empty_CRL;
   Test_OCSP ("ocsp_good_ca.der",          X509.OCSP.Status_Good,    X509.OCSP.Hash_SHA1,   Serial_Good,    False, False, False);
   Test_OCSP ("ocsp_good_ca_keyid.der",    X509.OCSP.Status_Good,    X509.OCSP.Hash_SHA1,   Serial_Good,    True,  False, False);
   Test_OCSP ("ocsp_revoked_ca.der",       X509.OCSP.Status_Revoked, X509.OCSP.Hash_SHA1,   Serial_Revoked, False, False, False);
   Test_OCSP ("ocsp_good_delegated.der",   X509.OCSP.Status_Good,    X509.OCSP.Hash_SHA1,   Serial_Good,    False, True,  False);
   Test_OCSP ("ocsp_revoked_delegated.der", X509.OCSP.Status_Revoked, X509.OCSP.Hash_SHA1,  Serial_Revoked, False, True,  False);
   Test_OCSP ("ocsp_good_sha256_nonce.der", X509.OCSP.Status_Good,   X509.OCSP.Hash_SHA256, Serial_Good,    False, False, True);
   Test_OCSP_Failure_Status;

   if Failures = 0 then
      Ada.Text_IO.Put_Line ("smoke_revocation: all checks passed");
   else
      Ada.Text_IO.Put_Line ("smoke_revocation:" & Failures'Image & " check(s) failed");
      CLI.Set_Exit_Status (CLI.Failure);
   end if;
end Smoke_Revocation;

with Ada.Command_Line;
with Ada.Streams;
with Ada.Streams.Stream_IO;
with Ada.Text_IO;
with Interfaces;
with X509;
with X509.DER;
with X509.Names;

procedure Smoke_X509 is
   package CLI renames Ada.Command_Line;
   package SIO renames Ada.Streams.Stream_IO;
   use type Interfaces.Unsigned_32;
   use type X509.Algorithm_ID;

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

   function Load_DER (Path : String) return X509.Byte_Seq is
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
            DER (I) :=
              X509.Byte
                (Raw (Ada.Streams.Stream_Element_Offset (I + 1)));
         end loop;
         return DER;
      end;
   end Load_DER;

begin
   if CLI.Argument_Count not in 1 .. 2 then
      Ada.Text_IO.Put_Line ("usage: smoke_x509 CERT.der [WILDCARD_CERT.der]");
      CLI.Set_Exit_Status (CLI.Failure);
      return;
   end if;

   declare
      DER  : constant X509.Byte_Seq := Load_DER (CLI.Argument (1));
      Cert : X509.Certificate;
      OK   : Boolean;
   begin
      X509.Parse (DER, Cert, OK);

      Check (OK, "parse generated DER certificate");
      if OK then
         Check (X509.Is_Valid (Cert), "certificate marked valid");
         Check (X509.Spans_Valid (Cert, DER'Last), "spans valid");
         Check (X509.Version (Cert) = 3, "version is v3");
         Check (X509.Has_Subject_CN (Cert), "subject CN present");
         Check (X509.Has_Issuer_CN (Cert), "issuer CN present");
         Check (X509.SAN_Count (Cert) >= 1, "DNS SAN present");
         Check (X509.IP_SAN_Count (Cert) >= 1, "IP SAN present");
         Check (X509.Matches_Hostname (Cert, DER, "localhost"),
                "hostname localhost matches SAN");
         Check (X509.Matches_Hostname (Cert, DER, "127.0.0.1"),
                "IPv4 address matches IP SAN");
         Check (X509.Matches_Hostname (Cert, DER, "::1"),
                "IPv6 address matches IP SAN");
         Check (not X509.Matches_Hostname (Cert, DER, "example.com"),
                "unrelated hostname rejected");
         Check (not X509.Matches_Hostname (Cert, DER, "2001:db8::1"),
                "unrelated IPv6 address rejected");
         Check (X509.CN_In_SAN (Cert, DER), "CN is represented in SAN");
         Check (X509.PK_Algorithm (Cert) = X509.Algo_RSA,
                "RSA public key algorithm");
         Check (X509.PK_Length (Cert) > 0, "public key bytes present");
         Check (X509.RSA_Exponent (Cert) = 65_537, "RSA exponent parsed");
         Check (X509.Sig_Algorithm (Cert) = X509.Algo_RSA_PKCS1_SHA256,
                "SHA-256 RSA signature algorithm");
         Check (X509.Sig_Length (Cert) > 0, "signature bytes present");
         Check (X509.Is_Date_Valid
                  (Cert, X509.Not_Before (Cert)),
                "date inside validity window accepted");
         Check (not X509.Is_Date_Valid
                  (Cert,
                   (Year => 2000, Month => 1, Day => 1,
                    Hour => 0, Minute => 0, Second => 0)),
                "date outside validity window rejected");

         --  Round 3 hardening checks: calendar leap-year & IP parser strictness
         Check (X509.Is_Valid_Date_Time
                  ((Year => 2024, Month => 2, Day => 29,
                    Hour => 12, Minute => 0, Second => 0)),
                "Feb 29 2024 (leap year) accepted");
         Check (not X509.Is_Valid_Date_Time
                  ((Year => 2025, Month => 2, Day => 29,
                    Hour => 12, Minute => 0, Second => 0)),
                "Feb 29 2025 (non-leap year) rejected");
         Check (not X509.Is_Valid_Date_Time
                  ((Year => 2100, Month => 2, Day => 29,
                    Hour => 12, Minute => 0, Second => 0)),
                "Feb 29 2100 (century non-leap) rejected");
         Check (X509.Is_Valid_Date_Time
                  ((Year => 2000, Month => 2, Day => 29,
                    Hour => 12, Minute => 0, Second => 0)),
                "Feb 29 2000 (400-year leap) accepted");
         Check (not X509.Matches_Hostname (Cert, DER, "127.0.0.01"),
                "IPv4 leading zero rejected in Matches_Hostname");
         Check (not X509.Matches_Hostname (Cert, DER, ":127.0.0.1"),
                "malformed leading colon rejected in Matches_Hostname");
         Check (not X509.Matches_Hostname (Cert, DER, "0:0:0:0:0:0:0::1"),
                "IPv6 :: with 8 groups rejected in Matches_Hostname");
      end if;

      if DER'Length > 16 then
         declare
            Trunc_Last : constant X509.N32 := DER'Last - X509.N32 (16);
            Trunc      : X509.Byte_Seq (0 .. Trunc_Last);
            Trunc_Cert : X509.Certificate;
            Trunc_OK   : Boolean;
         begin
            Trunc := DER (0 .. Trunc_Last);
            X509.Parse (Trunc, Trunc_Cert, Trunc_OK);
            Check (not Trunc_OK, "truncated DER rejected");
         end;
      else
         Check (False, "test certificate long enough for truncation check");
      end if;
   end;

   if CLI.Argument_Count = 2 then
      declare
         W_DER  : constant X509.Byte_Seq := Load_DER (CLI.Argument (2));
         W_Cert : X509.Certificate;
         W_OK   : Boolean;
      begin
         X509.Parse (W_DER, W_Cert, W_OK);
         Check (W_OK and then X509.Is_Valid (W_Cert), "parse wildcard test cert");
         if W_OK then
            Check (X509.Matches_Hostname (W_Cert, W_DER, "foo.example.com"),
                   "valid wildcard *.example.com matches foo.example.com");
            Check (not X509.Matches_Hostname (W_Cert, W_DER, "a.b.example.com"),
                   "wildcard *.example.com rejects multi-label a.b.example.com");
            Check (not X509.Matches_Hostname (W_Cert, W_DER, "example.com"),
                   "wildcard *.example.com rejects bare example.com");
            Check (not X509.Matches_Hostname (W_Cert, W_DER, "google.com"),
                   "TLD wildcard *.com rejected for google.com (RFC 6125 6.4.3)");
            Check (not X509.Matches_Hostname (W_Cert, W_DER, "foo.*.example.com"),
                   "double wildcard *.*.example.com rejected");
            Check (not X509.Matches_Hostname (W_Cert, W_DER, "*.example.com"),
                   "literal '*' in hostname rejected against wildcard SAN");
            Check (not X509.Matches_Hostname (W_Cert, W_DER, "a.com."),
                   "trailing-dot wildcard *.com. rejected");
            Check (not X509.Matches_Hostname (W_Cert, W_DER, "a..com"),
                   "empty-label wildcard *..com rejected");
            Check (not X509.Matches_Hostname (W_Cert, W_DER, ""),
                   "empty hostname rejected");
         end if;
      end;
   end if;

   --  RSASSA-PSS-params validation (RFC 4055 3.1 / RFC 5756 / RFC 8446)
   declare
      use type X509.Algorithm_ID;
      --  Valid PSS-SHA256: [0] SHA-256, [1] MGF1(SHA-256), [2] salt=32
      PSS_SHA256 : constant X509.Byte_Seq :=
        (0  => 16#30#, 1  => 16#34#,
         2  => 16#A0#, 3  => 16#0F#, 4  => 16#30#, 5  => 16#0D#,
         6  => 16#06#, 7  => 16#09#,
         8  => 16#60#, 9  => 16#86#, 10 => 16#48#, 11 => 16#01#,
         12 => 16#65#, 13 => 16#03#, 14 => 16#04#, 15 => 16#02#, 16 => 16#01#,
         17 => 16#05#, 18 => 16#00#,
         19 => 16#A1#, 20 => 16#1C#, 21 => 16#30#, 22 => 16#1A#,
         23 => 16#06#, 24 => 16#09#,
         25 => 16#2A#, 26 => 16#86#, 27 => 16#48#, 28 => 16#86#,
         29 => 16#F7#, 30 => 16#0D#, 31 => 16#01#, 32 => 16#01#, 33 => 16#08#,
         34 => 16#30#, 35 => 16#0D#, 36 => 16#06#, 37 => 16#09#,
         38 => 16#60#, 39 => 16#86#, 40 => 16#48#, 41 => 16#01#,
         42 => 16#65#, 43 => 16#03#, 44 => 16#04#, 45 => 16#02#, 46 => 16#01#,
         47 => 16#05#, 48 => 16#00#,
         49 => 16#A2#, 50 => 16#03#, 51 => 16#02#, 52 => 16#01#, 53 => 16#20#);

      --  Valid PSS-SHA384 (without NULL params on hash OIDs, salt=48)
      PSS_SHA384 : constant X509.Byte_Seq :=
        (0  => 16#30#, 1  => 16#30#,
         2  => 16#A0#, 3  => 16#0D#, 4  => 16#30#, 5  => 16#0B#,
         6  => 16#06#, 7  => 16#09#,
         8  => 16#60#, 9  => 16#86#, 10 => 16#48#, 11 => 16#01#,
         12 => 16#65#, 13 => 16#03#, 14 => 16#04#, 15 => 16#02#, 16 => 16#02#,
         17 => 16#A1#, 18 => 16#1A#, 19 => 16#30#, 20 => 16#18#,
         21 => 16#06#, 22 => 16#09#,
         23 => 16#2A#, 24 => 16#86#, 25 => 16#48#, 26 => 16#86#,
         27 => 16#F7#, 28 => 16#0D#, 29 => 16#01#, 30 => 16#01#, 31 => 16#08#,
         32 => 16#30#, 33 => 16#0B#, 34 => 16#06#, 35 => 16#09#,
         36 => 16#60#, 37 => 16#86#, 38 => 16#48#, 39 => 16#01#,
         40 => 16#65#, 41 => 16#03#, 42 => 16#04#, 43 => 16#02#, 44 => 16#02#,
         45 => 16#A2#, 46 => 16#03#, 47 => 16#02#, 48 => 16#01#, 49 => 16#30#);

      --  Valid PSS-SHA512 with explicit [3] trailerField = 1, salt=64
      PSS_SHA512_T : constant X509.Byte_Seq :=
        (0  => 16#30#, 1  => 16#35#,
         2  => 16#A0#, 3  => 16#0D#, 4  => 16#30#, 5  => 16#0B#,
         6  => 16#06#, 7  => 16#09#,
         8  => 16#60#, 9  => 16#86#, 10 => 16#48#, 11 => 16#01#,
         12 => 16#65#, 13 => 16#03#, 14 => 16#04#, 15 => 16#02#, 16 => 16#03#,
         17 => 16#A1#, 18 => 16#1A#, 19 => 16#30#, 20 => 16#18#,
         21 => 16#06#, 22 => 16#09#,
         23 => 16#2A#, 24 => 16#86#, 25 => 16#48#, 26 => 16#86#,
         27 => 16#F7#, 28 => 16#0D#, 29 => 16#01#, 30 => 16#01#, 31 => 16#08#,
         32 => 16#30#, 33 => 16#0B#, 34 => 16#06#, 35 => 16#09#,
         36 => 16#60#, 37 => 16#86#, 38 => 16#48#, 39 => 16#01#,
         40 => 16#65#, 41 => 16#03#, 42 => 16#04#, 43 => 16#02#, 44 => 16#03#,
         45 => 16#A2#, 46 => 16#03#, 47 => 16#02#, 48 => 16#01#, 49 => 16#40#,
         50 => 16#A3#, 51 => 16#03#, 52 => 16#02#, 53 => 16#01#, 54 => 16#01#);

      --  Invalid: empty SEQUENCE (implies SHA-1 default)
      PSS_Empty_Seq : constant X509.Byte_Seq := (0 => 16#30#, 1 => 16#00#);

      Bad_MGF     : X509.Byte_Seq := PSS_SHA256;
      Bad_Salt    : X509.Byte_Seq := PSS_SHA256;
      Bad_Trailer : X509.Byte_Seq := PSS_SHA512_T;
      P           : X509.N32;
      A           : X509.Algorithm_ID;
      V           : Boolean;
   begin
      P := 0;
      X509.DER.Parse_RSA_PSS_Params (PSS_SHA256, P, PSS_SHA256'Length, A, V);
      Check (V and then A = X509.Algo_RSA_PSS, "RSA-PSS SHA-256 params accepted");

      P := 0;
      X509.DER.Parse_RSA_PSS_Params (PSS_SHA384, P, PSS_SHA384'Length, A, V);
      Check (V and then A = X509.Algo_RSA_PSS_SHA384, "RSA-PSS SHA-384 params accepted");

      P := 0;
      X509.DER.Parse_RSA_PSS_Params (PSS_SHA512_T, P, PSS_SHA512_T'Length, A, V);
      Check (V and then A = X509.Algo_RSA_PSS_SHA512, "RSA-PSS SHA-512 + trailer=1 accepted");

      P := 0;
      X509.DER.Parse_RSA_PSS_Params (PSS_Empty_Seq, P, PSS_Empty_Seq'Length, A, V);
      Check (not V and then A = X509.Algo_Unknown, "RSA-PSS empty SEQUENCE (SHA-1 default) rejected");

      --  MGF1 hash mismatch (SHA-256 hash + MGF1-SHA384)
      Bad_MGF (46) := 16#02#;
      P := 0;
      X509.DER.Parse_RSA_PSS_Params (Bad_MGF, P, Bad_MGF'Length, A, V);
      Check (not V and then A = X509.Algo_Unknown, "RSA-PSS mismatched MGF1 hash rejected");

      --  Wrong saltLength (20 instead of 32)
      Bad_Salt (53) := 16#14#;
      P := 0;
      X509.DER.Parse_RSA_PSS_Params (Bad_Salt, P, Bad_Salt'Length, A, V);
      Check (not V and then A = X509.Algo_Unknown, "RSA-PSS wrong saltLength rejected");

      --  Bad trailerField (2 instead of 1)
      Bad_Trailer (54) := 16#02#;
      P := 0;
      X509.DER.Parse_RSA_PSS_Params (Bad_Trailer, P, Bad_Trailer'Length, A, V);
      Check (not V and then A = X509.Algo_Unknown, "RSA-PSS bad trailerField rejected");
   end;

   --  X509-H4: SPKI and signature AlgorithmIdentifier OID confusion tests
   declare
      use type X509.N32;
      use type X509.Byte;
      use type X509.Byte_Seq;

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

      --  OIDs
      OID_EC_PubKey  : constant X509.Byte_Seq :=
        (16#06#, 16#07#, 16#2A#, 16#86#, 16#48#, 16#CE#, 16#3D#, 16#02#, 16#01#);
      OID_ECDH       : constant X509.Byte_Seq :=
        (16#06#, 16#05#, 16#2B#, 16#81#, 16#04#, 16#01#, 16#0C#);
      OID_P256       : constant X509.Byte_Seq :=
        (16#06#, 16#08#, 16#2A#, 16#86#, 16#48#, 16#CE#, 16#3D#, 16#03#, 16#01#, 16#07#);
      OID_ECDSA_S256 : constant X509.Byte_Seq :=
        (16#06#, 16#08#, 16#2A#, 16#86#, 16#48#, 16#CE#, 16#3D#, 16#04#, 16#03#, 16#02#);
      OID_SHA256_RSA : constant X509.Byte_Seq :=
        (16#06#, 16#09#, 16#2A#, 16#86#, 16#48#, 16#86#, 16#F7#, 16#0D#, 16#01#, 16#01#, 16#0B#);
      OID_RSA_PK     : constant X509.Byte_Seq :=
        (16#06#, 16#09#, 16#2A#, 16#86#, 16#48#, 16#86#, 16#F7#, 16#0D#, 16#01#, 16#01#, 16#01#);

      --  Minimal valid DER v3 cert builder with custom SigAlg and SPKI AlgId
      function Make_Test_Cert
        (Sig_Alg_Seq  : X509.Byte_Seq;
         SPKI_Alg_Seq : X509.Byte_Seq) return X509.Byte_Seq
      is
         Ver    : constant X509.Byte_Seq := (16#A0#, 16#03#, 16#02#, 16#01#, 16#02#);
         Ser    : constant X509.Byte_Seq := (16#02#, 16#01#, 16#01#);
         DN     : constant X509.Byte_Seq :=
           TLV (16#30#, TLV (16#31#, TLV (16#30#,
                  (16#06#, 16#03#, 16#55#, 16#04#, 16#03#,
                   16#13#, 16#04#, 16#54#, 16#65#, 16#73#, 16#74#))));
         T1     : constant X509.Byte_Seq :=
           (16#17#, 16#0D#,
            16#32#, 16#36#, 16#30#, 16#31#, 16#30#, 16#31#,
            16#30#, 16#30#, 16#30#, 16#30#, 16#30#, 16#30#, 16#5A#);
         T2     : constant X509.Byte_Seq :=
           (16#17#, 16#0D#,
            16#32#, 16#37#, 16#30#, 16#31#, 16#30#, 16#31#,
            16#30#, 16#30#, 16#30#, 16#30#, 16#30#, 16#30#, 16#5A#);
         Val    : constant X509.Byte_Seq := TLV (16#30#, T1 & T2);
         EC_Pt  : X509.Byte_Seq (0 .. 65) := (0 => 16#00#, 1 => 16#04#, others => 16#11#);
         SPKI   : constant X509.Byte_Seq := TLV (16#30#, SPKI_Alg_Seq & TLV (16#03#, EC_Pt));
         TBS    : constant X509.Byte_Seq := TLV (16#30#, Ver & Ser & Sig_Alg_Seq & DN & Val & DN & SPKI);
         Sig_BS : constant X509.Byte_Seq := (16#03#, 16#05#, 16#00#, 16#01#, 16#02#, 16#03#, 16#04#);
      begin
         return TLV (16#30#, TBS & Sig_Alg_Seq & Sig_BS);
      end Make_Test_Cert;

      Now_T : constant X509.Date_Time :=
        (Year => 2026, Month => 6, Day => 1, Hour => 0, Minute => 0, Second => 0);

      procedure Check_Cert
        (Label        : String;
         Sig_Alg_Seq  : X509.Byte_Seq;
         SPKI_Alg_Seq : X509.Byte_Seq;
         Expect_Valid : Boolean)
      is
         D  : constant X509.Byte_Seq := Make_Test_Cert (Sig_Alg_Seq, SPKI_Alg_Seq);
         C  : X509.Certificate;
         OK : Boolean;
      begin
         X509.Parse (D, C, OK);
         if Expect_Valid then
            Check (OK and then X509.Is_Structurally_Valid (C, Now_T), Label);
         else
            Check ((not OK) or else (not X509.Is_Structurally_Valid (C, Now_T)), Label);
         end if;
      end Check_Cert;
   begin
      Check_Cert
        ("X509-H4 baseline: valid id-ecPublicKey + secp256r1 SPKI accepted",
         TLV (16#30#, OID_ECDSA_S256),
         TLV (16#30#, OID_EC_PubKey & OID_P256),
         True);
      Check_Cert
        ("X509-H4: id-ecDH + secp256r1 SPKI rejected (must require id-ecPublicKey)",
         TLV (16#30#, OID_ECDSA_S256),
         TLV (16#30#, OID_ECDH & OID_P256),
         False);
      Check_Cert
        ("X509-H4: bare secp256r1 OID in SPKI rejected",
         TLV (16#30#, OID_ECDSA_S256),
         TLV (16#30#, OID_P256),
         False);
      Check_Cert
        ("X509-H4: signature OID (sha256WithRSA) in SPKI rejected",
         TLV (16#30#, OID_ECDSA_S256),
         TLV (16#30#, OID_SHA256_RSA & (16#05#, 16#00#)),
         False);
      Check_Cert
        ("X509-H4: public-key OID (rsaEncryption) in signatureAlgorithm rejected",
         TLV (16#30#, OID_RSA_PK & (16#05#, 16#00#)),
         TLV (16#30#, OID_EC_PubKey & OID_P256),
         False);

      --  X509-H2: Unimplemented critical policy extensions MUST be rejected
      --  (RFC 5280 §4.2) and malformed policy extension DER MUST fail closed.
      declare
         OID_Cert_Policies : constant X509.Byte_Seq :=
           (16#06#, 16#03#, 16#55#, 16#1D#, 16#20#);
         OID_Policy_Map    : constant X509.Byte_Seq :=
           (16#06#, 16#03#, 16#55#, 16#1D#, 16#21#);
         OID_Policy_Cons   : constant X509.Byte_Seq :=
           (16#06#, 16#03#, 16#55#, 16#1D#, 16#24#);
         OID_Inhibit_Any   : constant X509.Byte_Seq :=
           (16#06#, 16#03#, 16#55#, 16#1D#, 16#36#);
         OID_Any_Policy    : constant X509.Byte_Seq :=
           (16#06#, 16#04#, 16#55#, 16#1D#, 16#20#, 16#00#);
         OID_Test_Pol_1    : constant X509.Byte_Seq :=
           (16#06#, 16#03#, 16#2A#, 16#03#, 16#04#);
         OID_Test_Pol_2    : constant X509.Byte_Seq :=
           (16#06#, 16#03#, 16#2A#, 16#03#, 16#05#);

         Valid_CP_Val  : constant X509.Byte_Seq :=
           TLV (16#30#, TLV (16#30#, OID_Any_Policy));
         Valid_PM_Val  : constant X509.Byte_Seq :=
           TLV (16#30#, TLV (16#30#, OID_Test_Pol_1 & OID_Test_Pol_2));
         Valid_PC_Val  : constant X509.Byte_Seq :=
           TLV (16#30#, (16#80#, 16#01#, 16#00#));
         Valid_IAP_Val : constant X509.Byte_Seq :=
           (16#02#, 16#01#, 16#00#);

         function Make_Ext
           (OID_TLV  : X509.Byte_Seq;
            Critical : Boolean;
            Val      : X509.Byte_Seq) return X509.Byte_Seq
         is
            Val_Oct : constant X509.Byte_Seq := TLV (16#04#, Val);
         begin
            if Critical then
               return TLV (16#30#, OID_TLV & (16#01#, 16#01#, 16#FF#) & Val_Oct);
            else
               return TLV (16#30#, OID_TLV & Val_Oct);
            end if;
         end Make_Ext;

         function Make_Cert_With_Ext (Ext_TLV : X509.Byte_Seq) return X509.Byte_Seq is
            Ver    : constant X509.Byte_Seq := (16#A0#, 16#03#, 16#02#, 16#01#, 16#02#);
            Ser    : constant X509.Byte_Seq := (16#02#, 16#01#, 16#01#);
            SigA   : constant X509.Byte_Seq := TLV (16#30#, OID_ECDSA_S256);
            DN     : constant X509.Byte_Seq :=
              TLV (16#30#, TLV (16#31#, TLV (16#30#,
                     (16#06#, 16#03#, 16#55#, 16#04#, 16#03#,
                      16#13#, 16#04#, 16#54#, 16#65#, 16#73#, 16#74#))));
            T1     : constant X509.Byte_Seq :=
              (16#17#, 16#0D#,
               16#32#, 16#36#, 16#30#, 16#31#, 16#30#, 16#31#,
               16#30#, 16#30#, 16#30#, 16#30#, 16#30#, 16#30#, 16#5A#);
            T2     : constant X509.Byte_Seq :=
              (16#17#, 16#0D#,
               16#32#, 16#37#, 16#30#, 16#31#, 16#30#, 16#31#,
               16#30#, 16#30#, 16#30#, 16#30#, 16#30#, 16#30#, 16#5A#);
            Val    : constant X509.Byte_Seq := TLV (16#30#, T1 & T2);
            EC_Pt  : X509.Byte_Seq (0 .. 65) := (0 => 16#00#, 1 => 16#04#, others => 16#11#);
            SPKI   : constant X509.Byte_Seq :=
              TLV (16#30#, TLV (16#30#, OID_EC_PubKey & OID_P256) & TLV (16#03#, EC_Pt));
            Exts   : constant X509.Byte_Seq := TLV (16#A3#, TLV (16#30#, Ext_TLV));
            TBS    : constant X509.Byte_Seq :=
              TLV (16#30#, Ver & Ser & SigA & DN & Val & DN & SPKI & Exts);
            Sig_BS : constant X509.Byte_Seq := (16#03#, 16#05#, 16#00#, 16#01#, 16#02#, 16#03#, 16#04#);
         begin
            return TLV (16#30#, TBS & SigA & Sig_BS);
         end Make_Cert_With_Ext;

         procedure Check_Ext_Cert
           (Label          : String;
            Ext_TLV        : X509.Byte_Seq;
            Expect_Valid   : Boolean;
            Expect_UnkCrit : Boolean := False;
            Expect_BadCont : Boolean := False)
         is
            D  : constant X509.Byte_Seq := Make_Cert_With_Ext (Ext_TLV);
            C  : X509.Certificate;
            OK : Boolean;
         begin
            X509.Parse (D, C, OK);
            if Expect_Valid then
               Check (OK
                      and then X509.Is_Structurally_Valid (C, Now_T)
                      and then not X509.Has_Unknown_Critical_Extension (C),
                      Label);
            else
               Check (OK
                      and then not X509.Is_Structurally_Valid (C, Now_T)
                      and then (not Expect_UnkCrit or else X509.Has_Unknown_Critical_Extension (C))
                      and then (not Expect_BadCont or else X509.Has_Bad_Ext_Content (C)),
                      Label);
            end if;
         end Check_Ext_Cert;
      begin
         Check_Ext_Cert
           ("X509-H2 baseline: non-critical valid certificatePolicies accepted",
            Make_Ext (OID_Cert_Policies, False, Valid_CP_Val),
            Expect_Valid => True);
         Check_Ext_Cert
           ("X509-H2: critical certificatePolicies rejected as unhandled critical ext",
            Make_Ext (OID_Cert_Policies, True, Valid_CP_Val),
            Expect_Valid   => False,
            Expect_UnkCrit => True);
         Check_Ext_Cert
           ("X509-H2: critical policyMappings rejected as unhandled critical ext",
            Make_Ext (OID_Policy_Map, True, Valid_PM_Val),
            Expect_Valid   => False,
            Expect_UnkCrit => True);
         Check_Ext_Cert
           ("X509-H2: critical policyConstraints rejected as unhandled critical ext",
            Make_Ext (OID_Policy_Cons, True, Valid_PC_Val),
            Expect_Valid   => False,
            Expect_UnkCrit => True);
         Check_Ext_Cert
           ("X509-H2: critical inhibitAnyPolicy rejected as unhandled critical ext",
            Make_Ext (OID_Inhibit_Any, True, Valid_IAP_Val),
            Expect_Valid   => False,
            Expect_UnkCrit => True);
         Check_Ext_Cert
           ("X509-H2: malformed non-critical policyMappings (NULL) rejected",
            Make_Ext (OID_Policy_Map, False, (16#05#, 16#00#)),
            Expect_Valid   => False,
            Expect_BadCont => True);
         Check_Ext_Cert
           ("X509-H2: malformed non-critical certificatePolicies (empty SEQ) rejected",
            Make_Ext (OID_Cert_Policies, False, (16#30#, 16#00#)),
            Expect_Valid   => False,
            Expect_BadCont => True);

         --  Diff-Fuzz Items 2, 3, 4: extension exact-consumption, DEFAULT FALSE,
         --  and certificatePolicies qualifiers strictness.
         declare
            OID_SKID : constant X509.Byte_Seq := (16#06#, 16#03#, 16#55#, 16#1D#, 16#0E#);
            OID_AKID : constant X509.Byte_Seq := (16#06#, 16#03#, 16#55#, 16#1D#, 16#23#);
            OID_EKU  : constant X509.Byte_Seq := (16#06#, 16#03#, 16#55#, 16#1D#, 16#25#);
            OID_BC   : constant X509.Byte_Seq := (16#06#, 16#03#, 16#55#, 16#1D#, 16#13#);
            OID_AIA  : constant X509.Byte_Seq :=
              (16#06#, 16#08#, 16#2B#, 16#06#, 16#01#, 16#05#, 16#05#, 16#07#, 16#01#, 16#01#);
            --  1.3.6.1.5.5.7.3.1 (id-kp-serverAuth)
            EKU_SA   : constant X509.Byte_Seq :=
              (16#06#, 16#08#, 16#2B#, 16#06#, 16#01#, 16#05#, 16#05#, 16#07#, 16#03#, 16#01#);
            --  1.3.6.1.5.5.7.48.2 (id-ad-caIssuers) + URI "http://a"
            AIA_Entry : constant X509.Byte_Seq :=
              TLV (16#30#,
                   (16#06#, 16#08#, 16#2B#, 16#06#, 16#01#, 16#05#, 16#05#, 16#07#, 16#30#, 16#02#,
                    16#86#, 16#08#, 16#68#, 16#74#, 16#74#, 16#70#, 16#3A#, 16#2F#, 16#2F#, 16#61#));
            --  Explicit critical = FALSE (01 01 00) on SKID extension
            Ext_Crit_False : constant X509.Byte_Seq :=
              TLV (16#30#,
                   OID_SKID & (16#01#, 16#01#, 16#00#) &
                   TLV (16#04#, (16#04#, 16#04#, 16#AA#, 16#BB#, 16#CC#, 16#DD#)));
         begin
            --  Item 2: exact consumption & outer tag checks
            Check_Ext_Cert
              ("Item2: SKID with trailing bytes rejected",
               Make_Ext (OID_SKID, False,
                 (16#04#, 16#04#, 16#AA#, 16#BB#, 16#CC#, 16#DD#, 16#04#, 16#02#, 16#11#, 16#22#)),
               Expect_Valid => False);
            Check_Ext_Cert
              ("Item2: SKID with non-OCTET-STRING (INTEGER) rejected",
               Make_Ext (OID_SKID, False, (16#02#, 16#01#, 16#2A#)),
               Expect_Valid => False);
            Check_Ext_Cert
              ("Item2: AKID with non-SEQUENCE (INTEGER) rejected",
               Make_Ext (OID_AKID, False, (16#02#, 16#01#, 16#2A#)),
               Expect_Valid => False);
            Check_Ext_Cert
              ("Item2: AKID with trailing bytes after SEQUENCE rejected",
               Make_Ext (OID_AKID, False,
                 (16#30#, 16#06#, 16#80#, 16#04#, 16#AA#, 16#BB#, 16#CC#, 16#DD#, 16#05#, 16#00#)),
               Expect_Valid => False);
            Check_Ext_Cert
              ("Item2: EKU with trailing bytes after SEQUENCE rejected",
               Make_Ext (OID_EKU, False, TLV (16#30#, EKU_SA) & (16#81#, 16#00#)),
               Expect_Valid => False);
            Check_Ext_Cert
              ("Item2: EKU with non-SEQUENCE (INTEGER) rejected",
               Make_Ext (OID_EKU, False, (16#02#, 16#01#, 16#2A#)),
               Expect_Valid => False);
            Check_Ext_Cert
              ("Item2: PolicyMappings with non-SEQUENCE inner element rejected",
               Make_Ext (OID_Policy_Map, False,
                 (16#30#, 16#06#, 16#80#, 16#04#, 16#AA#, 16#BB#, 16#CC#, 16#DD#)),
               Expect_Valid => False);
            Check_Ext_Cert
              ("Item2: AIA with trailing bytes after SEQUENCE rejected",
               Make_Ext (OID_AIA, False, TLV (16#30#, AIA_Entry) & (16#05#, 16#00#)),
               Expect_Valid => False);
            --  Item 3: explicit DER DEFAULT FALSE booleans
            Check_Ext_Cert
              ("Item3: explicit Extension.critical = FALSE (01 01 00) rejected",
               Ext_Crit_False,
               Expect_Valid => False);
            Check_Ext_Cert
              ("Item3: explicit BasicConstraints.cA = FALSE (01 01 00) rejected",
               Make_Ext (OID_BC, False, (16#30#, 16#03#, 16#01#, 16#01#, 16#00#)),
               Expect_Valid => False);
            --  Item 4: CertificatePolicies qualifiers strictness
            Check_Ext_Cert
              ("Item4: certificatePolicies with empty policyQualifiers SEQ rejected",
               Make_Ext (OID_Cert_Policies, False,
                 TLV (16#30#,
                      TLV (16#30#,
                           (16#06#, 16#04#, 16#55#, 16#1D#, 16#20#, 16#00#, 16#30#, 16#00#)))),
               Expect_Valid => False);
            Check_Ext_Cert
              ("Item4: certificatePolicies with trailing data in PolicyInformation rejected",
               Make_Ext (OID_Cert_Policies, False,
                 TLV (16#30#,
                      TLV (16#30#,
                           (16#06#, 16#04#, 16#55#, 16#1D#, 16#20#, 16#00#)
                           & TLV (16#30#,
                                  TLV (16#30#,
                                       (16#06#, 16#08#, 16#2B#, 16#06#, 16#01#, 16#05#,
                                        16#05#, 16#07#, 16#02#, 16#01#, 16#16#, 16#01#, 16#61#)))
                           & (16#05#, 16#00#)))),
               Expect_Valid => False);

            --  Strict cert AlgorithmIdentifier params + Issuer UniversalString/BMPString
            declare
               function Make_Custom_Cert
                 (Sig_Alg_TLV : X509.Byte_Seq;
                  Issuer_DN   : X509.Byte_Seq) return X509.Byte_Seq
               is
                  Ver    : constant X509.Byte_Seq := (16#A0#, 16#03#, 16#02#, 16#01#, 16#02#);
                  Ser    : constant X509.Byte_Seq := (16#02#, 16#01#, 16#07#);
                  Subj   : constant X509.Byte_Seq :=
                    TLV (16#30#, TLV (16#31#, TLV (16#30#,
                      (16#06#, 16#03#, 16#55#, 16#04#, 16#03#,
                       16#13#, 16#04#, 16#54#, 16#65#, 16#73#, 16#74#))));
                  T1     : constant X509.Byte_Seq :=
                    (16#17#, 16#0D#,
                     16#32#, 16#36#, 16#30#, 16#31#, 16#30#, 16#31#,
                     16#30#, 16#30#, 16#30#, 16#30#, 16#30#, 16#30#, 16#5A#);
                  T2     : constant X509.Byte_Seq :=
                    (16#17#, 16#0D#,
                     16#32#, 16#37#, 16#30#, 16#31#, 16#30#, 16#31#,
                     16#30#, 16#30#, 16#30#, 16#30#, 16#30#, 16#30#, 16#5A#);
                  Val    : constant X509.Byte_Seq := TLV (16#30#, T1 & T2);
                  EC_Pt  : X509.Byte_Seq (0 .. 65) := (0 => 16#00#, 1 => 16#04#, others => 16#11#);
                  SPKI   : constant X509.Byte_Seq :=
                    TLV (16#30#, TLV (16#30#, OID_EC_PubKey & OID_P256) & TLV (16#03#, EC_Pt));
                  TBS    : constant X509.Byte_Seq :=
                    TLV (16#30#, Ver & Ser & Sig_Alg_TLV & Issuer_DN & Val & Subj & SPKI);
                  Sig_BS : constant X509.Byte_Seq :=
                    (16#03#, 16#05#, 16#00#, 16#01#, 16#02#, 16#03#, 16#04#);
               begin
                  return TLV (16#30#, TBS & Sig_Alg_TLV & Sig_BS);
               end Make_Custom_Cert;

               Good_DN : constant X509.Byte_Seq :=
                 TLV (16#30#, TLV (16#31#, TLV (16#30#,
                   (16#06#, 16#03#, 16#55#, 16#04#, 16#03#,
                    16#13#, 16#04#, 16#54#, 16#65#, 16#73#, 16#74#))));
               --  Issuer with 10-byte UniversalString (invalid UTF-32, not multiple of 4)
               Bad_Issuer_Univ : constant X509.Byte_Seq :=
                 TLV (16#30#, TLV (16#31#, TLV (16#30#,
                   (16#06#, 16#03#, 16#55#, 16#04#, 16#03#,
                    16#1C#, 16#0A#, 16#00#, 16#00#, 16#00#, 16#41#, 16#00#, 16#00#, 16#00#, 16#42#, 16#00#, 16#00#))));
               RSA_SHA256_OK : constant X509.Byte_Seq :=
                 (16#30#, 16#0D#,
                  16#06#, 16#09#, 16#2A#, 16#86#, 16#48#, 16#86#, 16#F7#, 16#0D#, 16#01#, 16#01#, 16#0B#,
                  16#05#, 16#00#);
               RSA_SHA256_Trailing : constant X509.Byte_Seq :=
                 (16#30#, 16#0F#,
                  16#06#, 16#09#, 16#2A#, 16#86#, 16#48#, 16#86#, 16#F7#, 16#0D#, 16#01#, 16#01#, 16#0B#,
                  16#05#, 16#00#, 16#05#, 16#00#);
               RSA_SHA256_NoNull : constant X509.Byte_Seq :=
                 (16#30#, 16#0B#,
                  16#06#, 16#09#, 16#2A#, 16#86#, 16#48#, 16#86#, 16#F7#, 16#0D#, 16#01#, 16#01#, 16#0B#);
               ECDSA_With_Null : constant X509.Byte_Seq :=
                 (16#30#, 16#0C#,
                  16#06#, 16#08#, 16#2A#, 16#86#, 16#48#, 16#CE#, 16#3D#, 16#04#, 16#03#, 16#02#,
                  16#05#, 16#00#);

               C2  : X509.Certificate;
               OK2 : Boolean;
            begin
               X509.Parse (Make_Custom_Cert (RSA_SHA256_Trailing, Good_DN), C2, OK2);
               Check (not (OK2 and then X509.Is_Structurally_Valid (C2, Now_T)),
                      "CertAlg: RSA SHA-256 with trailing bytes in AlgorithmIdentifier rejected");
               X509.Parse (Make_Custom_Cert (RSA_SHA256_NoNull, Good_DN), C2, OK2);
               Check (not (OK2 and then X509.Is_Structurally_Valid (C2, Now_T)),
                      "CertAlg: RSA SHA-256 missing NULL param rejected");
               X509.Parse (Make_Custom_Cert (ECDSA_With_Null, Good_DN), C2, OK2);
               Check (not (OK2 and then X509.Is_Structurally_Valid (C2, Now_T)),
                      "CertAlg: ECDSA SHA-256 with NULL param rejected");
               X509.Parse (Make_Custom_Cert (RSA_SHA256_OK, Bad_Issuer_Univ), C2, OK2);
               Check (not (OK2 and then X509.Is_Structurally_Valid (C2, Now_T)),
                      "IssuerEnc: 10-byte UniversalString in Issuer DN rejected");

               --  2.8M Diff-Fuzz Bugs A-E Red Tests:
               --  Bug A: TAB (0x09) MUST NOT be stripped/collapsed as whitespace in DN_Spans_Equal
               declare
                  DN_Plain : constant X509.Byte_Seq :=
                    TLV (16#31#, TLV (16#30#,
                      (16#06#, 16#03#, 16#55#, 16#04#, 16#03#,
                       16#0C#, 16#09#, 16#6C#, 16#6F#, 16#63#, 16#61#, 16#6C#,
                       16#5F#, 16#69#, 16#63#, 16#61#)));  --  "local_ica"
                  DN_Tab : constant X509.Byte_Seq :=
                    TLV (16#31#, TLV (16#30#,
                      (16#06#, 16#03#, 16#55#, 16#04#, 16#03#,
                       16#0C#, 16#0B#, 16#09#, 16#20#, 16#6C#, 16#6F#, 16#63#,
                       16#61#, 16#6C#, 16#5F#, 16#69#, 16#63#, 16#61#)));  --  "\t local_ica"
                  --  Bug B: PrintableString vs BMPString & UniversalString normalization
                  DN_Prt : constant X509.Byte_Seq :=
                    TLV (16#31#, TLV (16#30#,
                      (16#06#, 16#03#, 16#55#, 16#04#, 16#03#,
                       16#13#, 16#0B#,
                       16#45#, 16#78#, 16#61#, 16#6D#, 16#70#, 16#6C#, 16#65#,
                       16#20#, 16#4F#, 16#72#, 16#67#)));  --  "Example Org"
                  DN_BMP : constant X509.Byte_Seq :=
                    TLV (16#31#, TLV (16#30#,
                      (16#06#, 16#03#, 16#55#, 16#04#, 16#03#,
                       16#1E#, 16#1E#,
                       16#00#, 16#20#, 16#00#, 16#20#,
                       16#00#, 16#65#, 16#00#, 16#78#, 16#00#, 16#61#, 16#00#, 16#6D#,
                       16#00#, 16#70#, 16#00#, 16#6C#, 16#00#, 16#65#,
                       16#00#, 16#20#, 16#00#, 16#20#,
                       16#00#, 16#6F#, 16#00#, 16#72#, 16#00#, 16#67#,
                       16#00#, 16#20#)));  --  "  example  org "
                  DN_Univ : constant X509.Byte_Seq :=
                    TLV (16#31#, TLV (16#30#,
                      (16#06#, 16#03#, 16#55#, 16#04#, 16#03#,
                       16#1C#, 16#2C#,
                       16#00#, 16#00#, 16#00#, 16#45#, 16#00#, 16#00#, 16#00#, 16#58#,
                       16#00#, 16#00#, 16#00#, 16#41#, 16#00#, 16#00#, 16#00#, 16#4D#,
                       16#00#, 16#00#, 16#00#, 16#50#, 16#00#, 16#00#, 16#00#, 16#4C#,
                       16#00#, 16#00#, 16#00#, 16#45#, 16#00#, 16#00#, 16#00#, 16#20#,
                       16#00#, 16#00#, 16#00#, 16#4F#, 16#00#, 16#00#, 16#00#, 16#52#,
                       16#00#, 16#00#, 16#00#, 16#47#)));  --  "EXAMPLE ORG"
                  S_Plain : constant X509.Span := (0, DN_Plain'Last, True);
                  S_Tab   : constant X509.Span := (0, DN_Tab'Last, True);
                  S_Prt   : constant X509.Span := (0, DN_Prt'Last, True);
                  S_BMP   : constant X509.Span := (0, DN_BMP'Last, True);
                  S_Univ  : constant X509.Span := (0, DN_Univ'Last, True);
               begin
                  Check (not X509.Names.DN_Spans_Equal (DN_Plain, S_Plain, DN_Tab, S_Tab),
                         "BugA: TAB (0x09) is not insignificant whitespace in DN_Spans_Equal");
                  Check (X509.Names.DN_Spans_Equal (DN_Prt, S_Prt, DN_BMP, S_BMP),
                         "BugB: PrintableString normalizes equal to BMPString");
                  Check (X509.Names.DN_Spans_Equal (DN_Prt, S_Prt, DN_Univ, S_Univ),
                         "BugB: PrintableString normalizes equal to UniversalString");
               end;

               --  Bug C: Matches_Hostname CN fallback checks
               declare
                  function Make_Subject_Cert
                    (Subj_CN  : String;
                     Exts_TLV : X509.Byte_Seq) return X509.Byte_Seq
                  is
                     Ver    : constant X509.Byte_Seq := (16#A0#, 16#03#, 16#02#, 16#01#, 16#02#);
                     Ser    : constant X509.Byte_Seq := (16#02#, 16#01#, 16#08#);
                     CN_B   : X509.Byte_Seq (0 .. X509.N32 (Subj_CN'Length) - 1);
                     T1     : constant X509.Byte_Seq :=
                       (16#17#, 16#0D#,
                        16#32#, 16#36#, 16#30#, 16#31#, 16#30#, 16#31#,
                        16#30#, 16#30#, 16#30#, 16#30#, 16#30#, 16#30#, 16#5A#);
                     T2     : constant X509.Byte_Seq :=
                       (16#17#, 16#0D#,
                        16#32#, 16#37#, 16#30#, 16#31#, 16#30#, 16#31#,
                        16#30#, 16#30#, 16#30#, 16#30#, 16#30#, 16#30#, 16#5A#);
                     Val    : constant X509.Byte_Seq := TLV (16#30#, T1 & T2);
                     EC_Pt  : constant X509.Byte_Seq (0 .. 65) := (0 => 16#00#, 1 => 16#04#, others => 16#11#);
                     SPKI   : constant X509.Byte_Seq :=
                       TLV (16#30#, TLV (16#30#, OID_EC_PubKey & OID_P256) & TLV (16#03#, EC_Pt));
                     Sig_BS : constant X509.Byte_Seq :=
                       (16#03#, 16#05#, 16#00#, 16#01#, 16#02#, 16#03#, 16#04#);
                  begin
                     for I in Subj_CN'Range loop
                        CN_B (X509.N32 (I - Subj_CN'First)) := X509.Byte (Character'Pos (Subj_CN (I)));
                     end loop;
                     declare
                        Subj : constant X509.Byte_Seq :=
                          TLV (16#30#, TLV (16#31#, TLV (16#30#,
                            (16#06#, 16#03#, 16#55#, 16#04#, 16#03#) & TLV (16#13#, CN_B))));
                        TBS  : constant X509.Byte_Seq :=
                          (if Exts_TLV'Length = 0 then
                              TLV (16#30#, Ver & Ser & RSA_SHA256_OK & Good_DN & Val & Subj & SPKI)
                           else
                              TLV (16#30#, Ver & Ser & RSA_SHA256_OK & Good_DN & Val & Subj & SPKI
                                           & TLV (16#A3#, TLV (16#30#, Exts_TLV))));
                     begin
                        return TLV (16#30#, TBS & RSA_SHA256_OK & Sig_BS);
                     end;
                  end Make_Subject_Cert;

                  Empty_Bytes : constant X509.Byte_Seq (1 .. 0) := (others => 0);
                  --  Cert with non-DNS CN containing spaces, no SAN
                  Cert_Space_CN : constant X509.Byte_Seq :=
                    Make_Subject_Cert ("SwissSign Gold CA - G2", Empty_Bytes);
                  --  Cert with DNS CN and email-only SAN (no dNSName/iPAddress)
                  Email_SAN_Ext : constant X509.Byte_Seq :=
                    Make_Ext ((16#06#, 16#03#, 16#55#, 16#1D#, 16#11#), False,
                      TLV (16#30#,
                           (16#81#, 16#10#,
                            16#75#, 16#73#, 16#65#, 16#72#, 16#40#,
                            16#65#, 16#78#, 16#61#, 16#6D#, 16#70#, 16#6C#, 16#65#,
                            16#2E#, 16#63#, 16#6F#, 16#6D#)));
                  Cert_Email_SAN : constant X509.Byte_Seq :=
                    Make_Subject_Cert ("example.com", Email_SAN_Ext);
                  --  Cert with DNS CN and NO SAN extension at all
                  Cert_No_SAN : constant X509.Byte_Seq :=
                    Make_Subject_Cert ("example.com", Empty_Bytes);
               begin
                  X509.Parse (Cert_Space_CN, C2, OK2);
                  Check (OK2 and then not X509.Names.Matches_Hostname (C2, Cert_Space_CN, "SwissSign Gold CA - G2"),
                         "BugC: CN fallback rejects non-DNS CN with spaces");
                  X509.Parse (Cert_Email_SAN, C2, OK2);
                  Check (OK2 and then not X509.Names.Matches_Hostname (C2, Cert_Email_SAN, "example.com"),
                         "BugC: CN fallback forbidden when email-only SAN extension is present");
                  X509.Parse (Cert_No_SAN, C2, OK2);
                  Check (OK2 and then X509.Names.Matches_Hostname (C2, Cert_No_SAN, "example.com"),
                         "BugC: CN fallback still matches valid DNS CN when no SAN present");
               end;

               --  Bug D: Parse_Name EOC tag 0x00, UniversalString > U+10FFFF, BMPString surrogate
               declare
                  Bad_Issuer_EOC : constant X509.Byte_Seq :=
                    TLV (16#30#, TLV (16#31#, TLV (16#30#,
                      (16#06#, 16#03#, 16#55#, 16#04#, 16#03#,
                       16#00#, 16#04#, 16#54#, 16#65#, 16#73#, 16#74#))));
                  Bad_Issuer_Univ_OOR : constant X509.Byte_Seq :=
                    TLV (16#30#, TLV (16#31#, TLV (16#30#,
                      (16#06#, 16#03#, 16#55#, 16#04#, 16#03#,
                       16#1C#, 16#04#, 16#41#, 16#42#, 16#43#, 16#44#))));
                  Bad_Issuer_BMP_Surr : constant X509.Byte_Seq :=
                    TLV (16#30#, TLV (16#31#, TLV (16#30#,
                      (16#06#, 16#03#, 16#55#, 16#04#, 16#03#,
                       16#1E#, 16#04#, 16#D8#, 16#00#, 16#00#, 16#41#))));
               begin
                  X509.Parse (Make_Custom_Cert (RSA_SHA256_OK, Bad_Issuer_EOC), C2, OK2);
                  Check (not (OK2 and then X509.Is_Structurally_Valid (C2, Now_T)),
                         "BugD: Name AttributeValue with EOC tag 0x00 rejected");
                  X509.Parse (Make_Custom_Cert (RSA_SHA256_OK, Bad_Issuer_Univ_OOR), C2, OK2);
                  Check (not (OK2 and then X509.Is_Structurally_Valid (C2, Now_T)),
                         "BugD: UniversalString codepoint > U+10FFFF rejected");
                  X509.Parse (Make_Custom_Cert (RSA_SHA256_OK, Bad_Issuer_BMP_Surr), C2, OK2);
                  Check (not (OK2 and then X509.Is_Structurally_Valid (C2, Now_T)),
                         "BugD: BMPString UTF-16 surrogate rejected");
               end;

               --  Bug E: SAN [4] directoryName malformed inner SEQUENCE and [8] registeredID bad OID
               Check_Ext_Cert
                 ("BugE: SAN directoryName (0xA4) with malformed inner SEQUENCE rejected",
                  Make_Ext ((16#06#, 16#03#, 16#55#, 16#1D#, 16#11#), False,
                    TLV (16#30#,
                         (16#A4#, 16#06#, 16#30#, 16#EB#, 16#31#, 16#02#, 16#05#, 16#00#))),
                  Expect_Valid => False);
               Check_Ext_Cert
                 ("BugE: SAN registeredID (0x88) with non-canonical OID rejected",
                  Make_Ext ((16#06#, 16#03#, 16#55#, 16#1D#, 16#11#), False,
                    TLV (16#30#,
                         (16#88#, 16#02#, 16#80#, 16#01#))),
                  Expect_Valid => False);

               --  Bug F: Parse_Name MUST reject non-universal / non-string tags on CN
               declare
                  function Make_CN_Tag_Cert (CN_Tag : X509.Byte) return X509.Byte_Seq is
                     Ver    : constant X509.Byte_Seq := (16#A0#, 16#03#, 16#02#, 16#01#, 16#02#);
                     Ser    : constant X509.Byte_Seq := (16#02#, 16#01#, 16#0A#);
                     Subj   : constant X509.Byte_Seq :=
                       TLV (16#30#, TLV (16#31#, TLV (16#30#,
                         (16#06#, 16#03#, 16#55#, 16#04#, 16#03#,
                          CN_Tag, 16#0B#,
                          16#65#, 16#78#, 16#61#, 16#6D#, 16#70#, 16#6C#, 16#65#,
                          16#2E#, 16#63#, 16#6F#, 16#6D#))));  --  "example.com"
                     T1     : constant X509.Byte_Seq :=
                       (16#17#, 16#0D#,
                        16#32#, 16#36#, 16#30#, 16#31#, 16#30#, 16#31#,
                        16#30#, 16#30#, 16#30#, 16#30#, 16#30#, 16#30#, 16#5A#);
                     T2     : constant X509.Byte_Seq :=
                       (16#17#, 16#0D#,
                        16#32#, 16#37#, 16#30#, 16#31#, 16#30#, 16#31#,
                        16#30#, 16#30#, 16#30#, 16#30#, 16#30#, 16#30#, 16#5A#);
                     Val    : constant X509.Byte_Seq := TLV (16#30#, T1 & T2);
                     EC_Pt  : constant X509.Byte_Seq (0 .. 65) := (0 => 16#00#, 1 => 16#04#, others => 16#11#);
                     SPKI   : constant X509.Byte_Seq :=
                       TLV (16#30#, TLV (16#30#, OID_EC_PubKey & OID_P256) & TLV (16#03#, EC_Pt));
                     TBS    : constant X509.Byte_Seq :=
                       TLV (16#30#, Ver & Ser & RSA_SHA256_OK & Good_DN & Val & Subj & SPKI);
                     Sig_BS : constant X509.Byte_Seq :=
                       (16#03#, 16#05#, 16#00#, 16#01#, 16#02#, 16#03#, 16#04#);
                  begin
                     return TLV (16#30#, TBS & RSA_SHA256_OK & Sig_BS);
                  end Make_CN_Tag_Cert;

                  C_Appl : constant X509.Byte_Seq := Make_CN_Tag_Cert (16#4C#);  --  appl [12]
                  C_Cont : constant X509.Byte_Seq := Make_CN_Tag_Cert (16#A0#);  --  cont [0]
                  C_Int  : constant X509.Byte_Seq := Make_CN_Tag_Cert (16#02#);  --  INTEGER
               begin
                  X509.Parse (C_Appl, C2, OK2);
                  Check (not (OK2 and then X509.Is_Structurally_Valid (C2, Now_T)),
                         "BugF: CN with APPLICATION tag 0x4C rejected structurally");
                  Check (not (OK2 and then X509.Names.Matches_Hostname (C2, C_Appl, "example.com")),
                         "BugF: CN with APPLICATION tag 0x4C does not match hostname");
                  X509.Parse (C_Cont, C2, OK2);
                  Check (not (OK2 and then X509.Is_Structurally_Valid (C2, Now_T)),
                         "BugF: CN with CONTEXT tag 0xA0 rejected structurally");
                  X509.Parse (C_Int, C2, OK2);
                  Check (not (OK2 and then X509.Is_Structurally_Valid (C2, Now_T)),
                         "BugF: CN with INTEGER tag 0x02 rejected structurally");
               end;

               --  Round 6 Red Tests (X509-R6-H1, X509-R6-H2, explicit v1, TLSFeature)
               declare
                  Ver    : constant X509.Byte_Seq := (16#A0#, 16#03#, 16#02#, 16#01#, 16#02#);
                  Ver_V1 : constant X509.Byte_Seq := (16#A0#, 16#03#, 16#02#, 16#01#, 16#00#);
                  Ser    : constant X509.Byte_Seq := (16#02#, 16#01#, 16#0B#);
                  T1     : constant X509.Byte_Seq :=
                    (16#17#, 16#0D#,
                     16#32#, 16#36#, 16#30#, 16#31#, 16#30#, 16#31#,
                     16#30#, 16#30#, 16#30#, 16#30#, 16#30#, 16#30#, 16#5A#);
                  T2     : constant X509.Byte_Seq :=
                    (16#17#, 16#0D#,
                     16#32#, 16#37#, 16#30#, 16#31#, 16#30#, 16#31#,
                     16#30#, 16#30#, 16#30#, 16#30#, 16#30#, 16#30#, 16#5A#);
                  Val    : constant X509.Byte_Seq := TLV (16#30#, T1 & T2);
                  Sig_BS : constant X509.Byte_Seq :=
                    (16#03#, 16#05#, 16#00#, 16#01#, 16#02#, 16#03#, 16#04#);
                  OID_RSA_Enc : constant X509.Byte_Seq :=
                    (16#06#, 16#09#, 16#2A#, 16#86#, 16#48#, 16#86#, 16#F7#, 16#0D#, 16#01#, 16#01#, 16#01#);
                  RSA_Alg : constant X509.Byte_Seq := TLV (16#30#, OID_RSA_Enc & (16#05#, 16#00#));
                  Mod_Bytes : constant X509.Byte_Seq (0 .. 256) := (0 => 16#00#, 1 => 16#C1#, others => 16#55#);
                  Mod_Int : constant X509.Byte_Seq := TLV (16#02#, Mod_Bytes);
                  Exp_Int : constant X509.Byte_Seq := (16#02#, 16#03#, 16#01#, 16#00#, 16#01#);
                  --  X509-R6-H1a: BIT STRING contains empty SEQUENCE (00 30 00); modulus/exp are siblings!
                  Bad_SPKI_Escape : constant X509.Byte_Seq :=
                    TLV (16#30#, RSA_Alg & (16#03#, 16#03#, 16#00#, 16#30#, 16#00#) & Mod_Int & Exp_Int);
                  Cert_SPKI_Escape : constant X509.Byte_Seq :=
                    TLV (16#30#,
                         TLV (16#30#, Ver & Ser & RSA_SHA256_OK & Good_DN & Val & Good_DN & Bad_SPKI_Escape)
                         & RSA_SHA256_OK & Sig_BS);
                  --  X509-R6-H1b: BIT STRING declares 3B + Mod + Exp, inner RSAPublicKey declares extra trailing garbage
                  Inner_RSA_Trail : constant X509.Byte_Seq :=
                    (0 => 16#00#) & TLV (16#30#, Mod_Int & Exp_Int & (16#05#, 16#00#));
                  Bad_SPKI_Trail : constant X509.Byte_Seq :=
                    TLV (16#30#, RSA_Alg & TLV (16#03#, Inner_RSA_Trail));
                  Cert_SPKI_Trail : constant X509.Byte_Seq :=
                    TLV (16#30#,
                         TLV (16#30#, Ver & Ser & RSA_SHA256_OK & Good_DN & Val & Good_DN & Bad_SPKI_Trail)
                         & RSA_SHA256_OK & Sig_BS);
                  --  Explicit v1 version (X.690 DEFAULT v1 must be omitted)
                  EC_Pt  : constant X509.Byte_Seq (0 .. 65) := (0 => 16#00#, 1 => 16#04#, others => 16#11#);
                  SPKI_EC : constant X509.Byte_Seq :=
                    TLV (16#30#, TLV (16#30#, OID_EC_PubKey & OID_P256) & TLV (16#03#, EC_Pt));
                  Cert_Explicit_V1 : constant X509.Byte_Seq :=
                    TLV (16#30#,
                         TLV (16#30#, Ver_V1 & Ser & RSA_SHA256_OK & Good_DN & Val & Good_DN & SPKI_EC)
                         & RSA_SHA256_OK & Sig_BS);
                  --  X509-R6-H2c: O=Evil encoded as IA5String (0x16)
                  Org_IA5_DN : constant X509.Byte_Seq :=
                    TLV (16#30#, TLV (16#31#, TLV (16#30#,
                      (16#06#, 16#03#, 16#55#, 16#04#, 16#0A#,
                       16#16#, 16#04#, 16#45#, 16#76#, 16#69#, 16#6C#))));
                  Cert_Org_IA5 : constant X509.Byte_Seq :=
                    TLV (16#30#,
                         TLV (16#30#, Ver & Ser & RSA_SHA256_OK & Good_DN & Val & Org_IA5_DN & SPKI_EC)
                         & RSA_SHA256_OK & Sig_BS);
                  --  X509-R6-H2d: SAN directoryName with invalid PrintableString ('@' = 0x40)
                  Bad_SAN_DirName : constant X509.Byte_Seq :=
                    TLV (16#30#, TLV (16#31#, TLV (16#30#,
                      (16#06#, 16#03#, 16#55#, 16#04#, 16#03#,
                       16#13#, 16#04#, 16#61#, 16#40#, 16#62#, 16#63#))));
               begin
                  X509.Parse (Cert_SPKI_Escape, C2, OK2);
                  Check (not (OK2 and then X509.Is_Structurally_Valid (C2, Now_T)),
                         "X509-R6-H1a: RSA SPKI BIT STRING escape into sibling INTEGERs rejected");
                  X509.Parse (Cert_SPKI_Trail, C2, OK2);
                  Check (not (OK2 and then X509.Is_Structurally_Valid (C2, Now_T)),
                         "X509-R6-H1b: RSA SPKI trailing bytes inside RSAPublicKey rejected");
                  X509.Parse (Cert_Explicit_V1, C2, OK2);
                  Check (not (OK2 and then X509.Is_Structurally_Valid (C2, Now_T)),
                         "X509-R6: explicit v1 version (DEFAULT) rejected");
                  X509.Parse (Cert_Org_IA5, C2, OK2);
                  Check (not (OK2 and then X509.Is_Structurally_Valid (C2, Now_T)),
                         "X509-R6-H2c: Organization (O) as IA5String (0x16) rejected");
                  Check_Ext_Cert
                    ("X509-R6-H2d: SAN directoryName with invalid PrintableString char rejected",
                     Make_Ext ((16#06#, 16#03#, 16#55#, 16#1D#, 16#11#), False,
                       TLV (16#30#, TLV (16#A4#, Bad_SAN_DirName))),
                     Expect_Valid => False);
                  Check_Ext_Cert
                    ("X509-R6: TLS Feature with non-minimal DER INTEGER (00 05) rejected",
                     Make_Ext ((16#06#, 16#08#, 16#2B#, 16#06#, 16#01#, 16#05#, 16#05#, 16#07#, 16#01#, 16#18#),
                       False, TLV (16#30#, (16#02#, 16#02#, 16#00#, 16#05#))),
                     Expect_Valid => False);
               end;
            end;
         end;
      end;
   end;

   if Failures = 0 then
      Ada.Text_IO.Put_Line ("SPARKx509 smoke: all checks passed");
      CLI.Set_Exit_Status (CLI.Success);
   else
      Ada.Text_IO.Put_Line
        ("SPARKx509 smoke:" & Natural'Image (Failures) & " failures");
      CLI.Set_Exit_Status (CLI.Failure);
   end if;
end Smoke_X509;

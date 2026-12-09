with Ada.Command_Line;
with Ada.Streams;
with Ada.Streams.Stream_IO;
with Ada.Text_IO;
with Interfaces;
with X509;
with X509.DER;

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

   if Failures = 0 then
      Ada.Text_IO.Put_Line ("SPARKx509 smoke: all checks passed");
      CLI.Set_Exit_Status (CLI.Success);
   else
      Ada.Text_IO.Put_Line
        ("SPARKx509 smoke:" & Natural'Image (Failures) & " failures");
      CLI.Set_Exit_Status (CLI.Failure);
   end if;
end Smoke_X509;

with X509.DER; use X509.DER;

package body X509.Parser with
   SPARK_Mode => On
is
   --  X509-H4: Algorithm domain separation invariant across all sub-parsers.
   function Algo_Domain_Valid (C : Certificate) return Boolean is
     ((C.PK_Algo = Algo_Unknown or else Is_Valid_PK_Algorithm (C.PK_Algo))
      and then (C.Sig_Algo = Algo_Unknown or else Is_Valid_Sig_Algorithm (C.Sig_Algo))
      and then (C.Sig_Algo_2 = Algo_Unknown or else Is_Valid_Sig_Algorithm (C.Sig_Algo_2)));

   --  Semantic parser invariant preserved across all extension sub-parsers
   --  and exported in Parse_Certificate's Post:
   --    * X509-H1: If NameConstraints is present and neither Bad_Ext_Content
   --      nor Bad_DER is set, at least one non-empty subtree span was parsed.
   --    * X509-H2: Any critical unimplemented policy extension sets
   --      Ext_Unknown_Critical (RFC 5280 §4.2 fail-closed).
   function No_NC_Yet (C : Certificate) return Boolean is
     (not C.Has_Name_Constraints
      and then not C.S_Permitted_Subtrees.Present
      and then not C.S_Excluded_Subtrees.Present
      and then not C.Unhandled_Crit_Policy);

   function Cert_Parse_Invariant (C : Certificate) return Boolean is
     ((not C.Has_Name_Constraints
       or else C.Bad_Ext_Content
       or else C.Bad_DER
       or else C.S_Permitted_Subtrees.Present
       or else C.S_Excluded_Subtrees.Present)
      and then (if not C.Has_Name_Constraints then
                  not C.S_Permitted_Subtrees.Present
                  and then not C.S_Excluded_Subtrees.Present)
      and then (not C.Unhandled_Crit_Policy
                or else C.Ext_Unknown_Critical));

   function NC_Invariant (DER : Byte_Seq; C : Certificate) return Boolean is
     (if C.Has_Name_Constraints
        and then not C.Bad_Ext_Content
        and then not C.Bad_DER
      then Span_In_Range (C.S_Permitted_Subtrees, DER'Last)
           and then Span_In_Range (C.S_Excluded_Subtrees, DER'Last)
           and then Valid_General_Subtrees (DER, C.S_Permitted_Subtrees)
           and then Valid_General_Subtrees (DER, C.S_Excluded_Subtrees))
   with Pre => DER'First = 0 and DER'Last < N32'Last;

   --  X.690 / RFC 5280: UniversalString is UTF-32BE (4 bytes per scalar value,
   --  no UTF-16 surrogates, <= U+10FFFF).
   function Valid_UniversalString
     (DER : Byte_Seq; Pos : N32; Len : N32) return Boolean
   with Pre => DER'Last < N32'Last
               and then Can_Read (DER, Pos, Len)
   is
      K      : N32 := Pos;
      End_At : constant N32 := Pos + Len;
   begin
      if Len mod 4 /= 0 then
         return False;
      end if;
      while End_At - K >= 4 loop
         pragma Loop_Variant (Decreases => End_At - K);
         pragma Loop_Invariant (K >= Pos and then K <= End_At);
         pragma Loop_Invariant (End_At <= DER'Last + 1);
         declare
            CP : constant Unsigned_32 :=
              Shift_Left (Unsigned_32 (DER (K)), 24)
              or Shift_Left (Unsigned_32 (DER (K + 1)), 16)
              or Shift_Left (Unsigned_32 (DER (K + 2)), 8)
              or Unsigned_32 (DER (K + 3));
         begin
            if CP > 16#0010_FFFF#
              or else CP in 16#D800# .. 16#DFFF#
            then
               return False;
            end if;
         end;
         K := K + 4;
      end loop;
      return True;
   end Valid_UniversalString;

   --  X.690 / RFC 5280: BMPString is UTF-16BE (2 bytes per BMP scalar value,
   --  no UTF-16 surrogates).
   function Valid_BMPString
     (DER : Byte_Seq; Pos : N32; Len : N32) return Boolean
   with Pre => DER'Last < N32'Last
               and then Can_Read (DER, Pos, Len)
   is
      K      : N32 := Pos;
      End_At : constant N32 := Pos + Len;
   begin
      if Len mod 2 /= 0 then
         return False;
      end if;
      while End_At - K >= 2 loop
         pragma Loop_Variant (Decreases => End_At - K);
         pragma Loop_Invariant (K >= Pos and then K <= End_At);
         pragma Loop_Invariant (End_At <= DER'Last + 1);
         declare
            CU : constant Unsigned_32 :=
              Shift_Left (Unsigned_32 (DER (K)), 8)
              or Unsigned_32 (DER (K + 1));
         begin
            if CU in 16#D800# .. 16#DFFF# then
               return False;
            end if;
         end;
         K := K + 2;
      end loop;
      return True;
   end Valid_BMPString;

   --  RFC 3629 strict UTF-8 validator: rejects overlong encodings, UTF-16
   --  surrogates (U+D800..U+DFFF), codepoints > U+10FFFF, stray continuations,
   --  and truncated sequences.
   function Valid_UTF8String
     (DER : Byte_Seq; Pos : N32; Len : N32) return Boolean
   with Pre => DER'Last < N32'Last
               and then Can_Read (DER, Pos, Len)
   is
      K      : N32 := Pos;
      End_At : constant N32 := Pos + Len;
   begin
      while K < End_At loop
         pragma Loop_Variant (Decreases => End_At - K);
         pragma Loop_Invariant (K >= Pos and then K <= End_At);
         pragma Loop_Invariant (End_At <= DER'Last + 1);
         declare
            B0 : constant Byte := DER (K);
         begin
            if B0 < 16#80# then
               K := K + 1;
            elsif B0 in 16#C2# .. 16#DF# then
               if End_At - K < 2 then return False; end if;
               if DER (K + 1) not in 16#80# .. 16#BF# then return False; end if;
               K := K + 2;
            elsif B0 in 16#E0# .. 16#EF# then
               if End_At - K < 3 then return False; end if;
               declare
                  B1 : constant Byte := DER (K + 1);
                  B2 : constant Byte := DER (K + 2);
               begin
                  if B1 not in 16#80# .. 16#BF# or else B2 not in 16#80# .. 16#BF# then
                     return False;
                  end if;
                  if B0 = 16#E0# and then B1 < 16#A0# then return False; end if;
                  if B0 = 16#ED# and then B1 > 16#9F# then return False; end if;
               end;
               K := K + 3;
            elsif B0 in 16#F0# .. 16#F4# then
               if End_At - K < 4 then return False; end if;
               declare
                  B1 : constant Byte := DER (K + 1);
                  B2 : constant Byte := DER (K + 2);
                  B3 : constant Byte := DER (K + 3);
               begin
                  if B1 not in 16#80# .. 16#BF#
                    or else B2 not in 16#80# .. 16#BF#
                    or else B3 not in 16#80# .. 16#BF#
                  then
                     return False;
                  end if;
                  if B0 = 16#F0# and then B1 < 16#90# then return False; end if;
                  if B0 = 16#F4# and then B1 > 16#8F# then return False; end if;
               end;
               K := K + 4;
            else
               return False;
            end if;
         end;
      end loop;
      return True;
   end Valid_UTF8String;

   OID_EMAIL_ADDR : constant Byte_Seq (0 .. 8) :=
     (16#2A#, 16#86#, 16#48#, 16#86#, 16#F7#, 16#0D#, 16#01#, 16#09#, 16#01#);

   --  Explicit encoding policy for Parse_Name so callers cannot silently drop
   --  string-encoding violations (e.g. T61String or invalid PrintableString/IA5):
   --    * Strict_Bad_DER       : folds any bad string encoding directly into Bad_DER
   --                             (used for SAN directoryName).
   --    * Record_Subject_Flag  : records bad string encoding in Bad_Subject_Enc
   --                             (Subject DN; rejected by Is_Structurally_Valid).
   --    * Legacy_Issuer_Compat : tolerates legacy issuer T61/PrintableString/IA5
   --                             for WebPKI/Limbo root compatibility; invalid
   --                             UTF-8/BMPString/UniversalString still set Bad_DER.
   type Name_Encoding_Policy is
     (Strict_Bad_DER,
      Record_Subject_Flag,
      Legacy_Issuer_Compat);

   procedure Parse_Name
     (DER             : in     Byte_Seq;
      Encoding_Policy : in     Name_Encoding_Policy;
      CN              :    out Span;
      Org             :    out Span;
      Country         :    out Span;
      Bad_Subject_Enc : in out Boolean;
      Bad_DER         : in out Boolean;
      OK              : in out Boolean)
   with Pre  => OK and DER'First <= DER'Last and DER'Last < N32'Last,
        Post => (if Bad_DER'Old then Bad_DER)
                and then (if Encoding_Policy /= Record_Subject_Flag then
                            Bad_Subject_Enc = Bad_Subject_Enc'Old)
                and then Span_In_Range (CN, DER'Last)
                and then Span_In_Range (Org, DER'Last)
                and then Span_In_Range (Country, DER'Last)
   is
      Pos       : N32 := DER'First;
      End_Pos   : constant N32 := DER'Last + 1;
      Set_Len   : N32;
      Set_End   : N32;
      Seq_Len   : N32;
      Seq_End   : N32;
      OID_Len   : N32;
      OID_Start : N32;
      Val_Len   : N32;
      Str_Tag   : Byte;

      procedure Flag_Bad_Encoding
      with Post => (if Bad_DER'Old then Bad_DER)
                   and then (if Encoding_Policy /= Record_Subject_Flag then
                               Bad_Subject_Enc = Bad_Subject_Enc'Old)
      is
      begin
         case Encoding_Policy is
            when Strict_Bad_DER       => Bad_DER := True;
            when Record_Subject_Flag  => Bad_Subject_Enc := True;
            when Legacy_Issuer_Compat => null;
         end case;
      end Flag_Bad_Encoding;
   begin
      CN      := (0, 0, False);
      Org     := (0, 0, False);
      Country := (0, 0, False);

      while OK and then Pos < End_Pos and then Pos <= DER'Last loop
         pragma Loop_Invariant (Pos in DER'Range);
         pragma Loop_Invariant (if Bad_DER'Loop_Entry then Bad_DER);
         pragma Loop_Invariant
           (if Encoding_Policy /= Record_Subject_Flag then
              Bad_Subject_Enc = Bad_Subject_Enc'Loop_Entry);
         pragma Loop_Invariant (Span_In_Range (CN, DER'Last));
         pragma Loop_Invariant (Span_In_Range (Org, DER'Last));
         pragma Loop_Invariant (Span_In_Range (Country, DER'Last));
         --  Each RDN is a non-empty SET of AttributeTypeAndValue SEQUENCEs
         if DER (Pos) /= TAG_SET then
            Bad_DER := True;
            Pos := End_Pos;
            exit;
         end if;
         Pos := Pos + 1;
         if Pos > DER'Last then OK := False; return; end if;
         Parse_Length (DER, Pos, Set_Len, OK);
         if not OK then return; end if;
         if Set_Len = 0 or else not Can_Read (DER, Pos, Set_Len)
           or else Pos + Set_Len > End_Pos
         then
            Bad_DER := True;
            Pos := End_Pos;
            exit;
         end if;
         Set_End := Pos + Set_Len;

         --  Walk EVERY ATV SEQUENCE inside the RDN SET (handles multi-valued RDNs)
         while OK and then Pos < Set_End and then Pos <= DER'Last loop
            pragma Loop_Invariant (Pos in DER'Range);
            pragma Loop_Invariant (Set_End <= End_Pos);
            pragma Loop_Invariant (if Bad_DER'Loop_Entry then Bad_DER);
            pragma Loop_Invariant
              (if Encoding_Policy /= Record_Subject_Flag then
                 Bad_Subject_Enc = Bad_Subject_Enc'Loop_Entry);
            pragma Loop_Invariant (Span_In_Range (CN, DER'Last));
            pragma Loop_Invariant (Span_In_Range (Org, DER'Last));
            pragma Loop_Invariant (Span_In_Range (Country, DER'Last));
            if DER (Pos) /= TAG_SEQUENCE then
               Bad_DER := True;
               Pos := Set_End;
               exit;
            end if;
            Pos := Pos + 1;
            if Pos > DER'Last then OK := False; return; end if;
            Parse_Length (DER, Pos, Seq_Len, OK);
            if not OK then return; end if;
            if Seq_Len = 0 or else not Can_Read (DER, Pos, Seq_Len)
              or else Pos + Seq_Len > Set_End
            then
               Bad_DER := True;
               Pos := Set_End;
               exit;
            end if;
            Seq_End := Pos + Seq_Len;

            --  OID
            if Pos >= Seq_End or else Pos > DER'Last
              or else DER (Pos) /= TAG_OID
            then
               Bad_DER := True;
               Pos := Seq_End;
            else
               Pos := Pos + 1;
               if Pos > DER'Last then OK := False; return; end if;
               Parse_Length (DER, Pos, OID_Len, OK);
               if not OK then return; end if;
               if OID_Len = 0 or else not Can_Read (DER, Pos, OID_Len)
                 or else Pos + OID_Len > Seq_End
               then
                  Bad_DER := True;
                  Pos := Seq_End;
               else
                  if not Is_Canonical_DER_OID (DER, Pos, OID_Len) then
                     Bad_DER := True;
                  end if;
                  OID_Start := Pos;
                  Pos := Pos + OID_Len;

                  --  Value (string type tag + length + value)
                  if Pos >= Seq_End or else Pos > DER'Last then
                     Bad_DER := True;
                     Pos := Seq_End;
                  else
                     Str_Tag := DER (Pos);
                     Pos := Pos + 1;

                     --  X.690 §8.1.2.4 / §8.1.5 / RFC 5280: tag 0x00 (EOC),
                     --  high-tag-number form (low 5 bits = 0x1F), and
                     --  non-UNIVERSAL classes (APPLICATION, CONTEXT, PRIVATE)
                     --  are invalid AttributeValue tags.
                     if Str_Tag = 16#00#
                       or else (Str_Tag and 16#1F#) = 16#1F#
                       or else (Str_Tag and 16#C0#) /= 0
                     then
                        Bad_DER := True;
                     end if;

                     --  Check for T61String (0x14)
                     if Str_Tag = 16#14# then
                        Flag_Bad_Encoding;
                     end if;

                     if Pos > DER'Last then OK := False; return; end if;
                     Parse_Length (DER, Pos, Val_Len, OK);
                     if not OK then return; end if;
                     if not Can_Read (DER, Pos, Val_Len)
                       or else Pos + Val_Len /= Seq_End
                     then
                        Bad_DER := True;
                        Pos := Seq_End;
                     else
                        --  Validate PrintableString charset
                        if Str_Tag = 16#13# and then Val_Len > 0 then
                           for J in N32 range 0 .. Val_Len - 1 loop
                              pragma Loop_Invariant (Pos + J in DER'Range);
                              pragma Loop_Invariant (if Bad_DER'Loop_Entry then Bad_DER);
                              pragma Loop_Invariant
                                (if Encoding_Policy /= Record_Subject_Flag then
                                   Bad_Subject_Enc = Bad_Subject_Enc'Loop_Entry);
                              if not Is_PrintableString_Char (DER (Pos + J)) then
                                 Flag_Bad_Encoding;
                              end if;
                           end loop;
                        --  Validate IA5String is 7-bit ASCII
                        elsif Str_Tag = 16#16# and then Val_Len > 0 then
                           for J in N32 range 0 .. Val_Len - 1 loop
                              pragma Loop_Invariant (Pos + J in DER'Range);
                              pragma Loop_Invariant (if Bad_DER'Loop_Entry then Bad_DER);
                              pragma Loop_Invariant
                                (if Encoding_Policy /= Record_Subject_Flag then
                                   Bad_Subject_Enc = Bad_Subject_Enc'Loop_Entry);
                              if DER (Pos + J) >= 16#80# then
                                 Flag_Bad_Encoding;
                              end if;
                           end loop;
                        --  X.690 / RFC 5280: UniversalString is UTF-32 (4B/char),
                        --  BMPString is UTF-16BE (2B/char). Validate alignment and
                        --  Unicode scalar value range (no surrogates, <= U+10FFFF)
                        --  in both Issuer and Subject.
                        elsif Str_Tag = 16#0C# then
                           if not Valid_UTF8String (DER, Pos, Val_Len) then
                              Flag_Bad_Encoding;
                              Bad_DER := True;
                           end if;
                        elsif Str_Tag = 16#1C# then
                           if not Valid_UniversalString (DER, Pos, Val_Len) then
                              Flag_Bad_Encoding;
                              Bad_DER := True;
                           end if;
                        elsif Str_Tag = 16#1E# then
                           if not Valid_BMPString (DER, Pos, Val_Len) then
                              Flag_Bad_Encoding;
                              Bad_DER := True;
                           end if;
                        end if;

                        --  Match OID and enforce RFC 5280 AttributeValue string
                        --  type tags; CN and O use DirectoryString (never IA5String),
                        --  and PKCS#9 emailAddress MUST use IA5String (RFC 5280).
                        if OID_Match (DER, OID_Start, OID_Len, OID_CN) then
                           if Str_Tag not in
                             16#0C# | 16#13# | 16#14# | 16#1C# | 16#1E#
                           then
                              Bad_DER := True;
                           elsif Val_Len > 0 then
                              CN := Make_Span (DER, Pos, Val_Len);
                           end if;
                        elsif OID_Match (DER, OID_Start, OID_Len, OID_ORG) then
                           if Str_Tag not in
                             16#0C# | 16#13# | 16#14# | 16#1C# | 16#1E#
                           then
                              Bad_DER := True;
                           elsif Val_Len > 0 then
                              Org := Make_Span (DER, Pos, Val_Len);
                           end if;
                        elsif OID_Match (DER, OID_Start, OID_Len, OID_COUNTRY) then
                           if Str_Tag not in 16#13# | 16#0C# then
                              Bad_DER := True;
                           elsif Val_Len > 0 then
                              Country := Make_Span (DER, Pos, Val_Len);
                           end if;
                        elsif OID_Match (DER, OID_Start, OID_Len, OID_EMAIL_ADDR) then
                           if Str_Tag /= 16#16# then
                              Bad_DER := True;
                           end if;
                        end if;

                        Pos := Seq_End;
                     end if;
                  end if;
               end if;
            end if;
         end loop;
         Pos := Set_End;
      end loop;
   end Parse_Name;

   ----------------------------------------------------------------------------
   --  Time parsing (UTCTime / GeneralizedTime)
   ----------------------------------------------------------------------------

   --  No forward declaration needed — Parse_Time_Value is fully SPARK

   function Digit (B : Byte) return Natural is (Natural (B) - 48)
   with Pre => B in 16#30# .. 16#39#;

   function Two_Digits (DER : Byte_Seq; Pos : N32) return Natural is
     (Digit (DER (Pos)) * 10 + Digit (DER (Pos + 1)))
   with Pre => DER'First = 0
               and then Pos < N32'Last
               and then Pos + 1 <= DER'Last
               and then DER (Pos) in 16#30# .. 16#39#
               and then DER (Pos + 1) in 16#30# .. 16#39#;

   --  Safe digit: 0..9 if ASCII digit, sets Bad if not
   procedure Safe_Digit
     (B : in Byte; Val : out Natural; Bad : in out Boolean)
   is
   begin
      if B in 16#30# .. 16#39# then
         Val := Natural (B) - 48;
      else
         Val := 0;
         Bad := True;
      end if;
   end Safe_Digit;

   procedure Safe_Two
     (B1, B2 : in Byte; Val : out Natural; Bad : in out Boolean)
   is
      D1, D2 : Natural;
   begin
      Safe_Digit (B1, D1, Bad);
      Safe_Digit (B2, D2, Bad);
      Val := D1 * 10 + D2;
   end Safe_Two;

   procedure Parse_Time_Value
     (DER  : in     Byte_Seq;
      Tag  : in     Byte;
      Pos  : in out N32;
      Len  : in     N32;
      T    :    out Date_Time;
      OK   : in out Boolean)
   with Pre  => OK and (Tag = TAG_UTCTIME or Tag = TAG_GENTIME),
        Post => (if OK then Is_Valid_Date_Time (T))
   is
      Y, M, D, Hr, Mn, Sc : Natural;
      Bad : Boolean := False;
   begin
      T := (others => 0);

      if DER'First /= 0 or else not Can_Read (DER, Pos, Len) then
         OK := False; return;
      end if;
      if Tag = TAG_GENTIME then
         if Len < 15 or else Pos > N32'Last - 15 or else Pos + 14 > DER'Last then
            OK := False; return;
         end if;
         --  GeneralizedTime: YYYYMMDDHHMMSSZ (15 bytes)
         declare
            YH, YL : Natural;
         begin
            Safe_Two (DER (Pos + 0), DER (Pos + 1), YH, Bad);
            Safe_Two (DER (Pos + 2), DER (Pos + 3), YL, Bad);
            Y := YH * 100 + YL;
         end;
         Safe_Two (DER (Pos + 4),  DER (Pos + 5),  M, Bad);
         Safe_Two (DER (Pos + 6),  DER (Pos + 7),  D, Bad);
         Safe_Two (DER (Pos + 8),  DER (Pos + 9),  Hr, Bad);
         Safe_Two (DER (Pos + 10), DER (Pos + 11), Mn, Bad);
         Safe_Two (DER (Pos + 12), DER (Pos + 13), Sc, Bad);
      else
         if Len < 13 or else Pos > N32'Last - 13 or else Pos + 12 > DER'Last then
            OK := False; return;
         end if;
         --  UTCTime: YYMMDDHHMMSSZ (13 bytes)
         Safe_Two (DER (Pos + 0),  DER (Pos + 1),  Y, Bad);
         if Y >= 50 then Y := 1900 + Y; else Y := 2000 + Y; end if;
         Safe_Two (DER (Pos + 2),  DER (Pos + 3),  M, Bad);
         Safe_Two (DER (Pos + 4),  DER (Pos + 5),  D, Bad);
         Safe_Two (DER (Pos + 6),  DER (Pos + 7),  Hr, Bad);
         Safe_Two (DER (Pos + 8),  DER (Pos + 9),  Mn, Bad);
         Safe_Two (DER (Pos + 10), DER (Pos + 11), Sc, Bad);
      end if;

      Pos := Pos + Len;

      if Bad then OK := False; return; end if;
      if M not in 1 .. 12 then OK := False; return; end if;
      if D < 1 or else D > Days_In_Month (Y, M) then OK := False; return; end if;
      if Hr > 23 then OK := False; return; end if;
      if Mn > 59 then OK := False; return; end if;
      if Sc > 59 then OK := False; return; end if;

      T := (Year => Y, Month => M, Day => D,
            Hour => Hr, Minute => Mn, Second => Sc);
   end Parse_Time_Value;

   ----------------------------------------------------------------------------
   --  Sub-procedures for certificate parsing
   ----------------------------------------------------------------------------

   --  1. Parse version [0] EXPLICIT + serial INTEGER
   procedure Parse_Version_Serial
     (DER   : in     Byte_Seq;
      Pos   : in out N32;
      C     : in out Certificate;
      Valid : in out Boolean)
   with Pre  => DER'First = 0 and DER'Last < N32'Last
                and No_NC_Yet (C),
        Post => No_NC_Yet (C)
   is
      Len   : N32;
      Found : Boolean;
      pragma Warnings (Off, Len);
   begin
      if not Valid then return; end if;

      --  Version [0] EXPLICIT (optional, default v1)
      if Pos <= DER'Last then
         Parse_Explicit_Tag (DER, Pos, TAG_VERSION, Len, Found, Valid);
         if not Valid then return; end if;
         if Found then
            if not Can_Read (DER, Pos, Len) then
               Valid := False; return;
            end if;
            declare
               Ver_End : constant N32 := Pos + Len;
               V_Len   : N32;
            begin
               --  INTEGER inside the version tag
               if Pos < Ver_End and then Pos <= DER'Last
                 and then DER (Pos) = TAG_INTEGER
               then
                  Pos := Pos + 1;
                  if Pos <= DER'Last then
                     Parse_Length (DER, Pos, V_Len, Valid);
                     if Valid and then V_Len = 1 and then Pos <= DER'Last
                       and then Pos + 1 = Ver_End
                     then
                        if DER (Pos) = 0 or else DER (Pos) > 2 then
                           --  RFC 5280 4.1.2.1 + X.690 11.5: v1(0) is DEFAULT
                           --  and must be omitted; only v2(1) and v3(2) are valid
                           --  explicit versions.
                           C.Bad_DER := True;
                        end if;
                        C.Cert_Version := Natural (DER (Pos)) + 1;
                        Pos := Ver_End;
                     else
                        C.Bad_DER := True;
                        Pos := Ver_End;
                     end if;
                  else
                     Valid := False; return;
                  end if;
               else
                  C.Bad_DER := True;
                  Pos := Ver_End;
               end if;
            end;
         else
            C.Cert_Version := 1;
         end if;
      end if;

      --  Serial Number (INTEGER)
      if not Valid or else Pos > DER'Last or else DER (Pos) /= TAG_INTEGER then
         Valid := False; return;
      end if;
      declare
         Serial_Start : N32;
      begin
         Pos := Pos + 1;
         if Pos > DER'Last then Valid := False; return; end if;
         Parse_Length (DER, Pos, Len, Valid);
         if not Valid then return; end if;
         Serial_Start := Pos;
         if Len = 0 then
            --  X.690 8.3.1: INTEGER must have at least one content octet
            C.Bad_DER := True;
            C.S_Serial := (0, 0, False);
         elsif not Can_Read (DER, Pos, Len) then
            Valid := False; return;
         else
            C.S_Serial := (First => Serial_Start, Last => Serial_Start + Len - 1,
                           Present => True);
         end if;

         --  RFC 5280 §4.1.2.2: Serial must be positive (high bit clear)
         --  and must not be all zeros.
         if Len > 0
            and then Can_Read (DER, Serial_Start, Len)
            and then Len - 1 <= DER'Last - Serial_Start
         then
            --  RFC 5280 §4.1.2.2: serial must be at most 20 octets
            if Len > 20 then
               C.Bad_Serial := True;
            end if;
            --  Negative check: first byte >= 0x80
            if DER (Serial_Start) >= 16#80# then
               C.Bad_Serial := True;
            end if;
            --  All-zeros check
            declare
               All_Zero : Boolean := True;
            begin
               for I in N32 range 0 .. Len - 1 loop
                  pragma Loop_Invariant (I <= Len - 1);
                  if DER (Serial_Start + I) /= 0 then
                     All_Zero := False;
                  end if;
               end loop;
               if All_Zero then
                  C.Bad_Serial := True;
               end if;
            end;
            --  DER non-minimal integer check (X.690 §8.3.2):
            --  Leading 0x00 only allowed if next byte >= 0x80
            --  Leading 0xFF only allowed if next byte < 0x80
            if Len > 1 and then Serial_Start + 1 <= DER'Last then
               if DER (Serial_Start) = 16#00#
                  and then DER (Serial_Start + 1) < 16#80#
               then
                  C.Bad_DER := True;
               end if;
               if DER (Serial_Start) = 16#FF#
                  and then DER (Serial_Start + 1) >= 16#80#
               then
                  C.Bad_DER := True;
               end if;
            end if;
         end if;

         Skip (DER, Pos, Len, Valid);
      end;
   end Parse_Version_Serial;

   --  Shared strict certificate signature AlgorithmIdentifier parameter check
   --  called by both Parse_TBS_Sig_Algorithm and Parse_Outer_Sig_And_Value.
   procedure Validate_Cert_Sig_Alg_Params
     (DER       : in     Byte_Seq;
      Param_Pos : in     N32;
      Alg_End   : in     N32;
      Algo      : in out Algorithm_ID;
      Bad_DER   : in out Boolean)
   with Pre  => DER'First = 0 and then DER'Last < N32'Last
                and then Param_Pos <= Alg_End
                and then Alg_End <= DER'Last + 1
                and then (Algo = Algo_Unknown or else Is_Valid_Sig_Algorithm (Algo)),
        Post => (if Bad_DER'Old then Bad_DER)
                and then (Algo = Algo_Unknown or else Is_Valid_Sig_Algorithm (Algo))
   is
   begin
      case Algo is
         when Algo_RSA_PKCS1_SHA1
            | Algo_RSA_PKCS1_SHA256
            | Algo_RSA_PKCS1_SHA384
            | Algo_RSA_PKCS1_SHA512 =>
            --  RFC 3279 §2.2.1 / RFC 4055 §5: RSA PKCS#1 parameters MUST be DER NULL (05 00)
            if Alg_End - Param_Pos /= 2
              or else Param_Pos > DER'Last - 1
              or else DER (Param_Pos) /= TAG_NULL
              or else DER (Param_Pos + 1) /= 16#00#
            then
               Bad_DER := True;
            end if;

         when Algo_RSA_PSS =>
            declare
               PSS_Pos : N32 := Param_Pos;
               PSS_OK  : Boolean;
            begin
               Parse_RSA_PSS_Params (DER, PSS_Pos, Alg_End, Algo, PSS_OK);
               if not PSS_OK then
                  Bad_DER := True;
               end if;
            end;

         when Algo_ECDSA_P256_SHA256
            | Algo_ECDSA_P384_SHA384
            | Algo_Ed25519
            | Algo_ML_DSA_44
            | Algo_ML_DSA_65
            | Algo_ML_DSA_87 =>
            --  RFC 5758 §3.2 / RFC 8410 §3 / RFC 9881 §2: parameters MUST be absent
            if Param_Pos /= Alg_End then
               Bad_DER := True;
            end if;

         when others =>
            null;
      end case;
   end Validate_Cert_Sig_Alg_Params;

   --  2. Parse TBS signature algorithm SEQUENCE { OID, params }
   procedure Parse_TBS_Sig_Algorithm
     (DER     : in     Byte_Seq;
      Pos     : in out N32;
      C       : in out Certificate;
      TBS_Alg :    out Span;
      Valid   : in out Boolean)
   with Pre  => DER'First = 0 and DER'Last < N32'Last
                and No_NC_Yet (C),
        Post => Span_In_Range (TBS_Alg, DER'Last)
                and then No_NC_Yet (C)
                and then (if Valid then
                            C.Sig_Algo = Algo_Unknown
                            or else Is_Valid_Sig_Algorithm (C.Sig_Algo))
   is
      Sig_Seq_Len : N32;
      Sig_Seq_End : N32;
   begin
      TBS_Alg := (0, 0, False);
      if not Valid then return; end if;
      if Pos > DER'Last then Valid := False; return; end if;
      Parse_Sequence (DER, Pos, Sig_Seq_Len, Valid);
      if not Valid then return; end if;
      if Sig_Seq_Len = 0 or else not Can_Read (DER, Pos, Sig_Seq_Len) then
         Valid := False; return;
      end if;
      Sig_Seq_End := Pos + Sig_Seq_Len;
      TBS_Alg := (First => Pos, Last => Sig_Seq_End - 1, Present => True);
      if Pos <= DER'Last then
         Parse_Sig_Algorithm_OID (DER, Pos, C.Sig_Algo, Valid);
         if not Valid or else Pos > Sig_Seq_End then
            Valid := False; return;
         end if;
         Validate_Cert_Sig_Alg_Params (DER, Pos, Sig_Seq_End, C.Sig_Algo, C.Bad_DER);
      end if;
      Pos := Sig_Seq_End;
   end Parse_TBS_Sig_Algorithm;

   --  3. Parse Validity SEQUENCE { notBefore, notAfter }
   procedure Parse_Validity
     (DER   : in     Byte_Seq;
      Pos   : in out N32;
      C     : in out Certificate;
      Valid : in out Boolean)
   with Pre  => DER'First = 0 and DER'Last < N32'Last
                and No_NC_Yet (C),
        Post => No_NC_Yet (C)
                and then (if Valid then
                            Is_Valid_Date_Time (C.Validity_Not_Before)
                            and then Is_Valid_Date_Time (C.Validity_Not_After))
   is
      T_Tag       : Byte;
      T_Len       : N32;
      Val_Seq_Len : N32;
      Val_Seq_End : N32;

      --  RFC 5280 §4.1.2.5 time format checks on a single time field.
      procedure Check_Time_Format
        (Tag             : in     Byte;
         T_Start         : in     N32;
         T_Ln            : in     N32;
         DT              : in     Date_Time;
         Bad_Time_Format : in out Boolean)
      with Global => (Input => DER),
           Post   => True
      is
      begin
         if (Tag = TAG_UTCTIME and then T_Ln /= 13)
           or else (Tag = TAG_GENTIME and then T_Ln /= 15)
         then
            Bad_Time_Format := True;
         end if;
         if T_Ln = 0 or else DER'First /= 0
            or else T_Start > DER'Last
            or else DER'Last - T_Start < T_Ln - 1
         then
            return;
         end if;
         declare
            Last_Pos : constant N32 := T_Start + T_Ln - 1;
         begin
            pragma Assert (Last_Pos <= DER'Last);
            --  Must end in 'Z' (0x5A)
            if DER (Last_Pos) /= 16#5A# then
               Bad_Time_Format := True;
            end if;
            --  GeneralizedTime must NOT have fractional seconds ('.' = 0x2E)
            if Tag = TAG_GENTIME and then T_Ln > 14 then
               for P in N32 range T_Start + 14 .. Last_Pos loop
                  pragma Loop_Invariant (P <= Last_Pos);
                  pragma Loop_Invariant (Last_Pos <= DER'Last);
                  if DER (P) = 16#2E# then
                     Bad_Time_Format := True;
                  end if;
               end loop;
            end if;
         end;
         --  Dates with year >= 2050 must use GeneralizedTime
         if Tag = TAG_UTCTIME and then DT.Year >= 2050 then
            Bad_Time_Format := True;
         end if;
         --  Dates with year <= 2049 must use UTCTime (not GeneralizedTime)
         if Tag = TAG_GENTIME and then DT.Year <= 2049 then
            Bad_Time_Format := True;
         end if;
      end Check_Time_Format;

   begin
      if not Valid then return; end if;
      if Pos > DER'Last then Valid := False; return; end if;

      Parse_Sequence (DER, Pos, Val_Seq_Len, Valid);
      if not Valid or else not Can_Read (DER, Pos, Val_Seq_Len) then
         Valid := False; return;
      end if;
      Val_Seq_End := Pos + Val_Seq_Len;

      --  notBefore
      if Pos >= Val_Seq_End or else Pos > DER'Last then
         Valid := False; return;
      end if;
      T_Tag := DER (Pos);
      if T_Tag /= TAG_UTCTIME and then T_Tag /= TAG_GENTIME then
         Valid := False; return;
      end if;
      Pos := Pos + 1;
      if Pos > DER'Last then Valid := False; return; end if;
      Parse_Length (DER, Pos, T_Len, Valid);
      if not Valid then return; end if;
      declare
         Time_Start : constant N32 := Pos;
         Time_Len   : constant N32 := T_Len;
         Saved_Tag  : constant Byte := T_Tag;
      begin
         Parse_Time_Value (DER, Saved_Tag, Pos, T_Len,
                           C.Validity_Not_Before, Valid);
         if not Valid then return; end if;
         declare
            DT_Copy : constant Date_Time := C.Validity_Not_Before;
         begin
            Check_Time_Format
              (Saved_Tag, Time_Start, Time_Len, DT_Copy, C.Bad_Time_Format);
         end;
      end;

      --  notAfter
      if Pos >= Val_Seq_End or else Pos > DER'Last then
         Valid := False; return;
      end if;
      T_Tag := DER (Pos);
      if T_Tag /= TAG_UTCTIME and then T_Tag /= TAG_GENTIME then
         Valid := False; return;
      end if;
      Pos := Pos + 1;
      if Pos > DER'Last then Valid := False; return; end if;
      Parse_Length (DER, Pos, T_Len, Valid);
      if not Valid then return; end if;
      declare
         Time_Start : constant N32 := Pos;
         Time_Len   : constant N32 := T_Len;
         Saved_Tag  : constant Byte := T_Tag;
      begin
         Parse_Time_Value (DER, Saved_Tag, Pos, T_Len,
                           C.Validity_Not_After, Valid);
         if not Valid then return; end if;
         declare
            DT_Copy : constant Date_Time := C.Validity_Not_After;
         begin
            Check_Time_Format
              (Saved_Tag, Time_Start, Time_Len, DT_Copy, C.Bad_Time_Format);
         end;
      end;

      if Pos /= Val_Seq_End then
         C.Bad_DER := True;
         Pos := Val_Seq_End;
      end if;
   end Parse_Validity;

   procedure Parse_SPKI_RSA_Key
     (BitStr      : in     Byte_Seq;
      Unused_Bits : in     Byte;
      PK_Buf      : in out Byte_Seq;
      PK_Buf_Len  : in out N32;
      PK_RSA_Exp  : in out Unsigned_32;
      Bad_PubKey  : in out Boolean;
      Bad_DER     : in out Boolean;
      Valid       : in out Boolean)
   with Pre  => Valid and BitStr'Length > 0 and BitStr'Last < N32'Last
                and PK_Buf'First = 0 and PK_Buf'Length = Max_PK_Bytes
   is
      Pos      : N32 := BitStr'First;
      BStr_End : constant N32 := BitStr'Last + 1;
   begin
      --  Byte-aligned RSA SPKI must have 0 unused bits
      if Unused_Bits /= 0 then
         Bad_DER := True;
      end if;
      --  RSA key: BIT STRING contains exact RSAPublicKey SEQUENCE { modulus, exponent }
      if BitStr (Pos) = TAG_SEQUENCE then
         declare
            Seq_Len : N32;
            Mod_Len : N32;
            Exp_Len : N32;
         begin
            Parse_Sequence (BitStr, Pos, Seq_Len, Valid);
            if not Valid or else Pos > BStr_End
              or else Seq_Len /= BStr_End - Pos
            then
               Bad_DER := True;
               Bad_PubKey := True;
               return;
            end if;
            if Pos < BStr_End and then Pos <= BitStr'Last
              and then BitStr (Pos) = TAG_INTEGER
            then
               Pos := Pos + 1;
               if Pos < BStr_End and then Pos <= BitStr'Last then
                  Parse_Length (BitStr, Pos, Mod_Len, Valid);
                  if Valid and then Pos <= BStr_End
                    and then Mod_Len <= BStr_End - Pos
                  then
                     if Mod_Len = 0 then
                        Bad_PubKey := True;
                     end if;
                     --  RFC 5280: RSA modulus must be positive
                     --  Check before stripping the leading zero byte
                     if Mod_Len > 0 and then Pos <= BitStr'Last
                        and then BitStr (Pos) >= 16#80#
                     then
                        Bad_PubKey := True;
                     end if;
                     --  DER: no unnecessary leading zero
                     if Mod_Len >= 2 and then Pos <= BitStr'Last
                        and then BitStr (Pos) = 0
                        and then Pos + 1 <= BitStr'Last
                        and then BitStr (Pos + 1) < 16#80#
                     then
                        Bad_DER := True;
                     end if;
                     --  Skip leading zero byte if present
                     if Mod_Len > 0 and then Pos <= BitStr'Last
                        and then BitStr (Pos) = 0
                     then
                        Pos := Pos + 1;
                        Mod_Len := Mod_Len - 1;
                     end if;
                     if Mod_Len = 0 or else Mod_Len > Max_PK_Bytes then
                        Bad_PubKey := True;
                     end if;
                     Copy_Bytes (BitStr, Pos, Mod_Len, PK_Buf, PK_Buf_Len);
                     Pos := Pos + Mod_Len;
                  else
                     Bad_PubKey := True;
                     return;
                  end if;
               else
                  Bad_PubKey := True;
                  return;
               end if;
            else
               Bad_PubKey := True;
               return;
            end if;
            --  Exponent INTEGER
            if Valid and then Pos < BStr_End and then Pos <= BitStr'Last
              and then BitStr (Pos) = TAG_INTEGER
            then
               Pos := Pos + 1;
               if Pos < BStr_End and then Pos <= BitStr'Last then
                  Parse_Length (BitStr, Pos, Exp_Len, Valid);
                  if Valid and then Exp_Len > 0
                     and then Pos <= BStr_End
                     and then Exp_Len <= BStr_End - Pos
                     and then Can_Read (BitStr, Pos, Exp_Len)
                     and then Exp_Len - 1 <= BitStr'Last - Pos
                  then
                     --  RFC 3279: exponent must be positive
                     if BitStr (Pos) >= 16#80# then
                        Bad_PubKey := True;
                     end if;
                     --  DER: no unnecessary leading zero
                     if Exp_Len >= 2
                        and then BitStr (Pos) = 0
                        and then Pos + 1 <= BitStr'Last
                        and then BitStr (Pos + 1) < 16#80#
                     then
                        Bad_DER := True;
                     end if;
                     --  A legitimate sign-padding zero (e >= 2^31, e.g.
                     --  00 80 00 00 01) is not part of the value.
                     if Exp_Len >= 2 and then BitStr (Pos) = 0 then
                        Pos := Pos + 1;
                        Exp_Len := Exp_Len - 1;
                     end if;
                     --  RFC 8017 3.1 / RFC 3279 2.3.1: e is an odd
                     --  integer >= 3, and this stack holds it in 32 bits.
                     if Exp_Len > 4 then
                        Bad_PubKey := True;
                     end if;
                     declare
                        Limit   : constant N32 := N32'Min (Exp_Len, 4);
                        RSA_Exp : Unsigned_32 := 0;
                     begin
                        pragma Assert (Limit <= Exp_Len);
                        pragma Assert (Limit >= 1);
                        for I in N32 range 0 .. Limit - 1 loop
                           pragma Loop_Invariant
                             (Pos in BitStr'Range
                              and then Exp_Len - 1 <= BitStr'Last - Pos
                              and then I <= Limit - 1
                              and then Limit <= Exp_Len);
                           pragma Assert (I < Exp_Len);
                           if I <= BitStr'Last - Pos then
                              RSA_Exp := RSA_Exp * 256 +
                                         Unsigned_32 (BitStr (Pos + I));
                           end if;
                        end loop;
                        PK_RSA_Exp := RSA_Exp;
                     end;
                     if PK_RSA_Exp < 3 or else (PK_RSA_Exp and 1) = 0 then
                        Bad_PubKey := True;
                     end if;
                     Pos := Pos + Exp_Len;
                  else
                     Bad_PubKey := True;
                     return;
                  end if;
               else
                  Bad_PubKey := True;
                  return;
               end if;
            else
               Bad_PubKey := True;
               return;
            end if;
            --  Exact end-of-container check inside RSAPublicKey BIT STRING
            if Pos /= BStr_End then
               Bad_DER := True;
               Bad_PubKey := True;
            end if;
         end;
      else
         Bad_PubKey := True;
      end if;
   end Parse_SPKI_RSA_Key;

   --  4. Parse SubjectPublicKeyInfo SEQUENCE { algorithm, publicKey }
   procedure Parse_SPKI
     (DER   : in     Byte_Seq;
      Pos   : in out N32;
      C     : in out Certificate;
      Valid : in out Boolean)
   with Pre  => DER'First = 0 and DER'Last < N32'Last
                and No_NC_Yet (C),
        Post => No_NC_Yet (C)
                and then (if Valid then
                            C.PK_Algo = Algo_Unknown
                            or else Is_Valid_PK_Algorithm (C.PK_Algo))
   is
      SPKI_Len     : N32;
      SPKI_End     : N32;
      Algo_Len     : N32;
      Algo_End     : N32;
      PK_Algo_ID   : Algorithm_ID := Algo_Unknown;
      Is_EC_PubKey : Boolean := False;
      Curve_Algo   : Algorithm_ID;
      BStr_Len     : N32;
      Unused_Bits  : Byte;
   begin
      if not Valid then return; end if;
      if Pos > DER'Last then Valid := False; return; end if;

      Parse_Sequence (DER, Pos, SPKI_Len, Valid);
      if not Valid then return; end if;
      if not Can_Read (DER, Pos, SPKI_Len) then
         Valid := False; return;
      end if;
      SPKI_End := Pos + SPKI_Len;

      --  Algorithm SEQUENCE { OID [, parameters] }
      if Pos > DER'Last then Valid := False; return; end if;
      Parse_Sequence (DER, Pos, Algo_Len, Valid);
      if not Valid then return; end if;
      if not Can_Read (DER, Pos, Algo_Len) then
         Valid := False; return;
      end if;
      Algo_End := Pos + Algo_Len;
      if Pos <= DER'Last then
         Parse_SPKI_Algorithm_OID (DER, Pos, PK_Algo_ID, Is_EC_PubKey, Valid);
      end if;

      --  X509-H4: Curve parameter OID is accepted ONLY for exact id-ecPublicKey
      --  (1.2.840.10045.2.1), with no trailing parameter bytes.
      if Valid and then Is_EC_PubKey then
         if Pos < Algo_End and then Pos <= DER'Last and then DER (Pos) = TAG_OID then
            Parse_EC_Curve_OID (DER, Pos, Curve_Algo, Valid);
            if Valid and then Curve_Algo in Algo_EC_P256 | Algo_EC_P384 then
               PK_Algo_ID := Curve_Algo;
               if Pos /= Algo_End then
                  C.Bad_PubKey := True;
               end if;
            end if;
         end if;
      end if;

      --  RFC 3279 / RFC 5280: RSA AlgorithmIdentifier parameters must be exact NULL
      if Valid and then PK_Algo_ID = Algo_RSA then
         if Pos + 2 /= Algo_End
            or else Pos + 1 > DER'Last
            or else DER (Pos) /= TAG_NULL
            or else DER (Pos + 1) /= 16#00#
         then
            C.Bad_PubKey := True;
         end if;
      end if;

      --  RFC 9881 Section 2 / RFC 8410 Section 3: ML-DSA and Ed25519
      --  AlgorithmIdentifier parameters MUST be absent.
      if Valid
         and then (Is_Post_Quantum_Algorithm (PK_Algo_ID)
                   or else PK_Algo_ID = Algo_Ed25519)
         and then Pos /= Algo_End
      then
         C.Bad_PubKey := True;
      end if;

      pragma Assert
        (PK_Algo_ID = Algo_Unknown or else Is_Valid_PK_Algorithm (PK_Algo_ID));
      C.PK_Algo := PK_Algo_ID;
      Pos := Algo_End;

      --  Public key BIT STRING
      if not Valid or else Pos > DER'Last or else DER (Pos) /= TAG_BITSTRING then
         Valid := False; return;
      end if;
      Pos := Pos + 1;
      if Pos > DER'Last then Valid := False; return; end if;
      Parse_Length (DER, Pos, BStr_Len, Valid);
      if not Valid or BStr_Len < 2 then Valid := False; return; end if;
      if Pos > DER'Last then Valid := False; return; end if;
      Unused_Bits := DER (Pos);
      Pos := Pos + 1;
      BStr_Len := BStr_Len - 1;  --  subtract unused bits byte
      --  Exact SPKI container bound: BIT STRING content must be readable and
      --  end exactly at SPKI_End (never allow trailing fields or BIT STRING escape).
      if not Can_Read (DER, Pos, BStr_Len) or else Pos + BStr_Len /= SPKI_End then
         Valid := False;
         return;
      end if;

      --  DER BIT STRING check: unused_bits must be 0..7,
      --  and if no value bytes then unused_bits must be 0
      if Unused_Bits > 7 then
         C.Bad_DER := True;
      end if;
      if BStr_Len = 0 and then Unused_Bits > 0 then
         C.Bad_DER := True;
      end if;
      --  DER BIT STRING: unused bits in last byte must be zero
      if Unused_Bits > 0 and then BStr_Len > 0
         and then Can_Read (DER, Pos, BStr_Len)
      then
         declare
            Last_Byte : constant Byte := DER (Pos + BStr_Len - 1);
            Mask      : constant Byte :=
              Shift_Left (1, Natural (Unused_Bits)) - 1;
         begin
            if (Last_Byte and Mask) /= 0 then
               C.Bad_DER := True;
            end if;
         end;
      end if;

      --  Record the BIT STRING content (RFC 6960 4.1.1 issuerKeyHash input)
      if BStr_Len > 0 and then Can_Read (DER, Pos, BStr_Len) then
         C.S_SPKI_Bits := (First => Pos, Last => Pos + BStr_Len - 1,
                           Present => True);
      end if;

      pragma Assert (No_NC_Yet (C));
      if PK_Algo_ID = Algo_RSA then
         Parse_SPKI_RSA_Key
           (DER (Pos .. Pos + BStr_Len - 1), Unused_Bits,
            C.PK_Buf, C.PK_Buf_Len, C.PK_RSA_Exp,
            C.Bad_PubKey, C.Bad_DER, Valid);
         Pos := Pos + BStr_Len;
      else
         --  EC / Ed25519 / ML-DSA: raw key bytes in BIT STRING
         --  All supported non-RSA SPKI encodings are byte-aligned (Unused_Bits = 0).
         if PK_Algo_ID /= Algo_Unknown and then Unused_Bits /= 0 then
            C.Bad_DER := True;
         end if;
         if PK_Algo_ID = Algo_ML_DSA_44
            and then (Unused_Bits /= 0 or else BStr_Len /= 1312)
         then
            C.Bad_PubKey := True;
         elsif PK_Algo_ID = Algo_ML_DSA_65
            and then (Unused_Bits /= 0 or else BStr_Len /= 1952)
         then
            C.Bad_PubKey := True;
         elsif PK_Algo_ID = Algo_ML_DSA_87
            and then (Unused_Bits /= 0 or else BStr_Len /= 2592)
         then
            C.Bad_PubKey := True;
         elsif PK_Algo_ID = Algo_EC_P256
            and then (BStr_Len /= 65 or else Pos > DER'Last
                      or else DER (Pos) /= 16#04#)
         then
            C.Bad_PubKey := True;
         elsif PK_Algo_ID = Algo_EC_P384
            and then (BStr_Len /= 97 or else Pos > DER'Last
                      or else DER (Pos) /= 16#04#)
         then
            C.Bad_PubKey := True;
         elsif PK_Algo_ID in Algo_EC_Ed25519 | Algo_Ed25519
            and then BStr_Len /= 32
         then
            C.Bad_PubKey := True;
         end if;
         Copy_Bytes (DER, Pos, BStr_Len, C.PK_Buf, C.PK_Buf_Len);
         Skip (DER, Pos, BStr_Len, Valid);
      end if;

      if Valid and then Pos /= SPKI_End then
         C.Bad_DER := True;
      end if;
      Pos := SPKI_End;
   end Parse_SPKI;

   --  5. Parse optional issuerUniqueID [1], subjectUniqueID [2]
   procedure Parse_Unique_IDs
     (DER   : in     Byte_Seq;
      Pos   : in out N32;
      C     : in out Certificate;
      Valid : in out Boolean)
   with Pre  => DER'First = 0 and DER'Last < N32'Last
                and No_NC_Yet (C),
        Post => No_NC_Yet (C)
   is
   begin
      if not Valid then return; end if;

      --  issuerUniqueID [1] IMPLICIT BIT STRING OPTIONAL
      --  subjectUniqueID [2] IMPLICIT BIT STRING OPTIONAL
      --  RFC 5280 §4.1.2.8: only allowed in v2 and v3
      if Pos <= DER'Last and then C.S_TBS.Present
         and then Pos <= C.S_TBS.Last
      then
         --  issuerUniqueID: IMPLICIT BIT STRING MUST be primitive (0x81) in DER
         if Pos <= DER'Last and then
            (DER (Pos) = 16#A1# or DER (Pos) = 16#81#)
         then
            C.Has_Unique_ID := True;
            if DER (Pos) = 16#A1# then
               C.Bad_DER := True;
            end if;
            --  Validate BIT STRING content
            declare
               Save_Pos : constant N32 := Pos;
               Uid_Len  : N32;
            begin
               Pos := Pos + 1;
               if Pos <= DER'Last then
                  Parse_Length (DER, Pos, Uid_Len, Valid);
                  if not Valid or else not Is_Valid_DER_BitString_Content (DER, Pos, Uid_Len) then
                     C.Bad_DER := True;
                  end if;
               end if;
               Pos := Save_Pos;
               Valid := True;
            end;
            Skip_TLV (DER, Pos, Valid);
         end if;
         --  subjectUniqueID: IMPLICIT BIT STRING MUST be primitive (0x82) in DER
         if Valid and then Pos <= DER'Last
            and then Pos <= C.S_TBS.Last
            and then (DER (Pos) = 16#A2# or DER (Pos) = 16#82#)
         then
            C.Has_Unique_ID := True;
            if DER (Pos) = 16#A2# then
               C.Bad_DER := True;
            end if;
            --  Validate BIT STRING content
            declare
               Save_Pos : constant N32 := Pos;
               Uid_Len  : N32;
            begin
               Pos := Pos + 1;
               if Pos <= DER'Last then
                  Parse_Length (DER, Pos, Uid_Len, Valid);
                  if not Valid or else not Is_Valid_DER_BitString_Content (DER, Pos, Uid_Len) then
                     C.Bad_DER := True;
                  end if;
               end if;
               Pos := Save_Pos;
               Valid := True;
            end;
            Skip_TLV (DER, Pos, Valid);
         end if;
      end if;
   end Parse_Unique_IDs;

   --  6. Extension sub-procedures
   --  Each handles one extension type. Pos is "in" — the outer loop
   --  advances past Ext_Seq_End regardless.

   --  Mandatory exact-envelope opener for every recognized extension value.
   --  Operates on the narrowed extension-value slice DER (Val_Start .. Val_End - 1)
   --  so reading outside the extension OCTET STRING is structurally unprovable.
   procedure Open_Ext_TLV
     (DER          : in     Byte_Seq;
      Expected_Tag : in     Byte;
      Allow_Empty  : in     Boolean;
      Body_Pos     :    out N32;
      Body_End     :    out N32;
      OK           :    out Boolean)
   with Pre  => DER'Length > 0 and then DER'Last < N32'Last,
        Post => (if OK then
                   Body_Pos >= DER'First
                   and then Body_Pos <= Body_End
                   and then Body_End = DER'Last + 1
                   and then (Allow_Empty or else Body_Pos < Body_End)
                   and then (if Body_Pos < Body_End then Body_Pos in DER'Range))
   is
      P         : N32 := DER'First;
      Inner_Len : N32;
      Len_OK    : Boolean := True;
   begin
      Body_Pos := DER'First;
      Body_End := DER'First;
      OK := False;
      if DER'Length < 2 or else DER (P) /= Expected_Tag then
         return;
      end if;
      P := P + 1;
      if P > DER'Last then
         return;
      end if;
      Parse_Length (DER, P, Inner_Len, Len_OK);
      if not Len_OK
        or else (Inner_Len > 0 and then not Can_Read (DER, P, Inner_Len))
        or else P + Inner_Len /= DER'Last + 1
        or else (not Allow_Empty and then Inner_Len = 0)
      then
         return;
      end if;
      Body_Pos := P;
      Body_End := P + Inner_Len;
      OK := True;
   end Open_Ext_TLV;

   procedure Parse_Ext_SAN
     (DER                       : in     Byte_Seq;
      Is_Critical               : in     Boolean;
      Has_Subject               : in     Boolean;
      SAN_Noncrit_Empty_Subj    : in out Boolean;
      SAN_Critical_With_Subject : in out Boolean;
      Bad_SAN                   : in out Boolean;
      SAN_Ext_Value             : in out Span;
      SAN_Num                   : in out Natural;
      SANs                      : in out SAN_Array;
      IP_SAN_Num                : in out Natural;
      IP_SANs                   : in out SAN_Array;
      SAN_Has_Email             : in out Boolean;
      SAN_Has_Other_Name        : in out Boolean;
      Bad_DER                   : in out Boolean;
      Consumed_End              :    out N32;
      Valid                     : in out Boolean)
   with Pre  => DER'Length > 0 and then DER'Last < N32'Last,
        Post => (if Bad_DER'Old then Bad_DER)
                and then (if Valid and then not Bad_SAN and then not Bad_DER
                          then Consumed_End = DER'Last + 1)
   is
      P         : N32;
      Inner_End : N32;
      Env_OK    : Boolean;
   begin
      Consumed_End := DER'First;
      if not Valid then return; end if;
      if not Is_Critical and then not Has_Subject then
         SAN_Noncrit_Empty_Subj := True;
      end if;
      if Is_Critical and then Has_Subject then
         SAN_Critical_With_Subject := True;
      end if;
      Open_Ext_TLV (DER, TAG_SEQUENCE, False, P, Inner_End, Env_OK);
      if not Env_OK then
         SAN_Ext_Value := (0, 0, False);
         Bad_SAN := True;
         Bad_DER := True;
         return;
      end if;
      SAN_Ext_Value := (First => P, Last => Inner_End - 1, Present => True);
      while Valid and then P < Inner_End and then P <= DER'Last loop
         pragma Loop_Invariant (P in DER'Range);
         pragma Loop_Invariant (if Bad_DER'Loop_Entry then Bad_DER);
         declare
            GN_Tag : constant Byte := DER (P);
            GN_Len : N32;
         begin
            P := P + 1;
            if P > DER'Last then
               Valid := False; exit;
            end if;
            Parse_Length (DER, P, GN_Len, Valid);
            if not Valid then exit; end if;

            if GN_Tag = GN_DNS_NAME then
               if GN_Len = 0 then
                  Bad_SAN := True;
               elsif Can_Read (DER, P, GN_Len)
                 and then GN_Len - 1 <= DER'Last - P
               then
                  if DER (P) = 16#2E#
                    or else DER (P + GN_Len - 1) = 16#2E#
                  then
                     Bad_SAN := True;
                  end if;
                  declare
                     Bad_DNS : Boolean := False;
                  begin
                     for J in N32 range 0 .. GN_Len - 1 loop
                        pragma Loop_Invariant (J <= GN_Len - 1);
                        declare
                           Ch : constant Byte := DER (P + J);
                        begin
                           if not (Ch in
                              16#61# .. 16#7A#
                            | 16#41# .. 16#5A#
                            | 16#30# .. 16#39#
                            | 16#2D# | 16#2E# | 16#2A#)
                           then
                              Bad_DNS := True;
                           end if;
                           if Ch = 16#2E# and then J > 0
                             and then DER (P + J - 1) = 16#2E#
                           then
                              Bad_DNS := True;
                           end if;
                        end;
                     end loop;
                     if Bad_DNS then
                        Bad_SAN := True;
                     end if;
                  end;
                  if SAN_Num < Max_SANs then
                     SAN_Num := SAN_Num + 1;
                     SANs (SAN_Num) :=
                       (First => P, Last => P + GN_Len - 1, Present => True);
                  end if;
               end if;
            elsif GN_Tag = GN_RFC822_NAME then
               SAN_Has_Email := True;
               if GN_Len = 0 then
                  Bad_SAN := True;
               elsif Can_Read (DER, P, GN_Len)
                 and then GN_Len - 1 <= DER'Last - P
               then
                  declare
                     Has_At   : Boolean := False;
                     Bad_Char : Boolean := False;
                  begin
                     for J in N32 range 0 .. GN_Len - 1 loop
                        pragma Loop_Invariant (J <= GN_Len - 1);
                        declare
                           Ch : constant Byte := DER (P + J);
                        begin
                           if Ch = 16#40# then
                              Has_At := True;
                           end if;
                           if Ch <= 16#20# or else Ch >= 16#7F#
                             or else Ch in 16#22# | 16#28# | 16#29#
                                         | 16#2C# | 16#3B# | 16#3C# | 16#3E# | 16#5C#
                           then
                              Bad_Char := True;
                           end if;
                        end;
                     end loop;
                     if not Has_At or else Bad_Char then
                        Bad_SAN := True;
                     end if;
                  end;
               end if;
            elsif GN_Tag = GN_URI then
               if GN_Len = 0 then
                  Bad_SAN := True;
               elsif Can_Read (DER, P, GN_Len)
                 and then GN_Len - 1 <= DER'Last - P
               then
                  declare
                     Has_Scheme : Boolean := False;
                     Bad_ASCII  : Boolean := False;
                  begin
                     for J in N32 range 0 .. GN_Len - 1 loop
                        pragma Loop_Invariant (J <= GN_Len - 1);
                        if DER (P + J) = 0 or else DER (P + J) > 127 then
                           Bad_ASCII := True;
                        end if;
                        if GN_Len >= 3 and then J <= GN_Len - 3
                          and then DER (P + J) = 16#3A#
                          and then DER (P + J + 1) = 16#2F#
                          and then DER (P + J + 2) = 16#2F#
                        then
                           Has_Scheme := True;
                        end if;
                     end loop;
                     if not Has_Scheme or else Bad_ASCII then
                        Bad_SAN := True;
                     end if;
                  end;
               end if;
            elsif GN_Tag = GN_IP_ADDRESS then
               if GN_Len /= 4 and then GN_Len /= 16 then
                  Bad_SAN := True;
               elsif Can_Read (DER, P, GN_Len) and then IP_SAN_Num < Max_SANs then
                  IP_SAN_Num := IP_SAN_Num + 1;
                  IP_SANs (IP_SAN_Num) :=
                    (First => P, Last => P + GN_Len - 1, Present => True);
               end if;
            elsif GN_Tag = GN_OTHER_NAME then
               SAN_Has_Other_Name := True;
               if GN_Len = 0 then
                  Bad_SAN := True;
               end if;
            elsif GN_Tag = GN_DIR_NAME then
               --  RFC 5280 §4.2.1.6: [4] EXPLICIT Name (SEQUENCE OF RDN)
               if GN_Len = 0
                 or else not Can_Read (DER, P, GN_Len)
                 or else DER (P) /= TAG_SEQUENCE
               then
                  Bad_SAN := True;
               else
                  declare
                     DP      : N32 := P + 1;
                     D_Len   : N32 := 0;
                     D_OK    : Boolean := True;
                     D_CN    : Span;
                     D_Org   : Span;
                     D_Ctry  : Span;
                     D_Bad_E : Boolean := False;
                     D_Bad_D : Boolean := False;
                  begin
                     if DP > DER'Last then
                        Bad_SAN := True;
                     else
                        Parse_Length (DER, DP, D_Len, D_OK);
                        if not D_OK
                          or else not Can_Read (DER, DP, D_Len)
                          or else DP + D_Len /= P + GN_Len
                        then
                           Bad_SAN := True;
                        else
                           if D_Len > 0 then
                              Parse_Name
                                (DER             => DER (DP .. DP + D_Len - 1),
                                 Encoding_Policy => Strict_Bad_DER,
                                 CN              => D_CN,
                                 Org             => D_Org,
                                 Country         => D_Ctry,
                                 Bad_Subject_Enc => D_Bad_E,
                                 Bad_DER         => D_Bad_D,
                                 OK              => D_OK);
                           end if;
                           if not D_OK or else D_Bad_D then
                              Bad_SAN := True;
                           end if;
                        end if;
                     end if;
                  end;
               end if;
            elsif GN_Tag = GN_REGISTERED_ID then
               if GN_Len = 0
                 or else not Can_Read (DER, P, GN_Len)
                 or else not Is_Canonical_DER_OID (DER, P, GN_Len)
               then
                  Bad_SAN := True;
               end if;
            elsif GN_Tag in GN_X400_ADDRESS | GN_EDI_NAME then
               if GN_Len = 0 then
                  Bad_SAN := True;
               end if;
            else
               Bad_SAN := True;
            end if;

            Skip (DER, P, GN_Len, Valid);
         end;
      end loop;
      if Valid and then P /= Inner_End then
         Bad_DER := True;
      end if;
      Consumed_End := P;
   end Parse_Ext_SAN;

   procedure Parse_Ext_Basic_Constraints
     (DER              : in     Byte_Seq;
      Is_Critical      : in     Boolean;
      Ext_Basic_Crit   : in out Boolean;
      Ext_Is_CA        : in out Boolean;
      Ext_Has_Path_Len : in out Boolean;
      Ext_Path_Len     : in out Natural;
      Bad_Ext_Content  : in out Boolean;
      Bad_DER          : in out Boolean;
      Consumed_End     :    out N32;
      Valid            : in out Boolean)
   with Pre  => DER'Length > 0 and then DER'Last < N32'Last,
        Post => (if Bad_Ext_Content'Old then Bad_Ext_Content)
                and then (if Bad_DER'Old then Bad_DER)
                and then (if Valid and then not Bad_Ext_Content and then not Bad_DER
                          then Consumed_End = DER'Last + 1)
   is
      P         : N32;
      Inner_End : N32;
      Env_OK    : Boolean;
   begin
      Consumed_End := DER'First;
      if not Valid then return; end if;
      Ext_Basic_Crit := Is_Critical;
      Open_Ext_TLV (DER, TAG_SEQUENCE, True, P, Inner_End, Env_OK);
      if not Env_OK then
         Bad_DER := True;
         Bad_Ext_Content := True;
         return;
      end if;
      if P < Inner_End then
         if P <= DER'Last and then DER (P) = TAG_BOOLEAN then
            P := P + 1;
            if P > DER'Last then
               Valid := False;
               return;
            end if;
            declare
               B_Len : N32;
            begin
               Parse_Length (DER, P, B_Len, Valid);
               if Valid and then B_Len = 1
                  and then P <= DER'Last
                  and then P + 1 <= Inner_End
               then
                  --  X.690 §11.5: cA is BOOLEAN DEFAULT FALSE, so explicit
                  --  FALSE (0x00) MUST be omitted in DER; only 0xFF is valid.
                  if DER (P) /= 16#FF# then
                     Bad_DER := True;
                  end if;
                  Ext_Is_CA := DER (P) /= 0;
                  P := P + 1;
               elsif Valid then
                  Bad_DER := True;
                  Skip (DER, P, B_Len, Valid);
               end if;
            end;
         end if;
         if Valid and then P < Inner_End
            and then P <= DER'Last
            and then DER (P) = TAG_INTEGER
         then
            P := P + 1;
            if P > DER'Last then
               Valid := False;
               return;
            end if;
            declare
               PL_Len : N32;
            begin
               Parse_Length (DER, P, PL_Len, Valid);
               if Valid then
                  if PL_Len = 0 or else not Can_Read (DER, P, PL_Len)
                    or else P + PL_Len > Inner_End
                  then
                     Bad_DER := True;
                     Bad_Ext_Content := True;
                  elsif not Is_Minimal_DER_Integer (DER, P, PL_Len) then
                     Bad_DER := True;
                     Bad_Ext_Content := True;
                  elsif DER (P) >= 16#80# or else PL_Len > 3 then
                     Bad_DER := True;
                     Bad_Ext_Content := True;
                  else
                     declare
                        PL_Val : Natural := 0;
                     begin
                        for I in N32 range 0 .. PL_Len - 1 loop
                           pragma Loop_Invariant (PL_Val <= 1025);
                           pragma Loop_Invariant (P + PL_Len - 1 <= DER'Last);
                           declare
                              B : constant Natural := Natural (DER (P + I));
                           begin
                              if PL_Val <= 3 then
                                 PL_Val := PL_Val * 256 + B;
                              elsif PL_Val = 4 and then B = 0 then
                                 PL_Val := 1024;
                              else
                                 PL_Val := 1025;
                              end if;
                           end;
                           exit when PL_Val = 1025;
                        end loop;
                        if PL_Val <= 1024 then
                           Ext_Has_Path_Len := True;
                           Ext_Path_Len := PL_Val;
                        else
                           Bad_Ext_Content := True;
                        end if;
                     end;
                  end if;
                  Skip (DER, P, PL_Len, Valid);
               end if;
            end;
         end if;
         if Valid and then P /= Inner_End then
            Bad_DER := True;
         end if;
      end if;
      Consumed_End := P;
   end Parse_Ext_Basic_Constraints;

   procedure Parse_Ext_Key_Usage
     (DER                : in     Byte_Seq;
      Is_Critical        : in     Boolean;
      Ext_Key_Usage_Crit : in out Boolean;
      Ext_Has_Key_Usage  : in out Boolean;
      Ext_Key_Usage      : in out Unsigned_16;
      Empty_Key_Usage    : in out Boolean;
      Bad_DER            : in out Boolean;
      Consumed_End       :    out N32;
      Valid              : in out Boolean)
   with Pre  => DER'Length > 0 and then DER'Last < N32'Last,
        Post => (if Bad_DER'Old then Bad_DER)
                and then (if Valid and then not Bad_DER
                          then Consumed_End = DER'Last + 1)
   is
      Body_Pos    : N32;
      Body_End    : N32;
      Env_OK      : Boolean;
      P           : N32;
      BS_Len      : N32;
      Unused_Bits : Byte;
   begin
      Consumed_End := DER'First;
      if not Valid then return; end if;
      Ext_Key_Usage_Crit := Is_Critical;
      --  Key Usage: non-empty BIT STRING consuming exact extnValue
      Open_Ext_TLV (DER, TAG_BITSTRING, False, Body_Pos, Body_End, Env_OK);
      if not Env_OK then
         Bad_DER := True;
         return;
      end if;
      P := Body_Pos;
      BS_Len := Body_End - Body_Pos;
      Unused_Bits := DER (P);
      if not Is_Valid_DER_BitString_Content (DER, P, BS_Len) then
         Bad_DER := True;
      end if;
      P := P + 1;
      BS_Len := BS_Len - 1;
      Ext_Has_Key_Usage := True;
      if BS_Len >= 1 and then P <= DER'Last then
         --  First byte of key usage bits
         Ext_Key_Usage := Unsigned_16 (DER (P)) * 256;
         if BS_Len >= 2 and then P + 1 <= DER'Last then
            Ext_Key_Usage :=
              Ext_Key_Usage or Unsigned_16 (DER (P + 1));
         end if;
         if BS_Len > 2 then
            --  More than 2 octets implies bits beyond bit 15
            --  (undefined KeyUsage bits); mark bit 15 so
            --  strict validators (RFC 9881 §5) reject it.
            Ext_Key_Usage := Ext_Key_Usage or 16#0001#;
         end if;
      end if;
      --  RFC 5280 4.2.1.3: KU with no bits set is invalid
      if Ext_Key_Usage = 0 then
         Empty_Key_Usage := True;
      end if;
      --  X.690 §11.2.2: DER named bit list trailing zero bits MUST be removed.
      if BS_Len >= 1 and then Unused_Bits <= 7
        and then Can_Read (DER, P, BS_Len)
      then
         declare
            Last_Byte : constant Byte := DER (P + BS_Len - 1);
            Lowest_Used_Bit : constant Byte :=
              Shift_Left (1, Natural (Unused_Bits));
         begin
            if BS_Len >= 2 and then Last_Byte = 0 then
               Bad_DER := True;
            end if;
            if Last_Byte /= 0
              and then (Last_Byte and Lowest_Used_Bit) = 0
            then
               Bad_DER := True;
            end if;
         end;
      end if;
      Consumed_End := Body_End;
   end Parse_Ext_Key_Usage;

   procedure Parse_Ext_SKID
     (DER                 : in     Byte_Seq;
      Is_Critical         : in     Boolean;
      S_Subject_Key_ID    : in out Span;
      Bad_Ext_Criticality : in out Boolean;
      Bad_Ext_Content     : in out Boolean;
      Bad_DER             : in out Boolean;
      Consumed_End        :    out N32;
      Valid               : in out Boolean)
   with Pre  => DER'Length > 0 and then DER'Last < N32'Last,
        Post => (if Bad_Ext_Content'Old then Bad_Ext_Content)
                and then (if Bad_DER'Old then Bad_DER)
                and then (if Valid and then not Bad_Ext_Content and then not Bad_DER
                          then Consumed_End = DER'Last + 1)
   is
      Body_Pos : N32;
      Body_End : N32;
      Env_OK   : Boolean;
   begin
      Consumed_End := DER'First;
      if not Valid then return; end if;
      --  RFC 5280 §4.2.1.2: SKID MUST NOT be critical
      if Is_Critical then
         Bad_Ext_Criticality := True;
      end if;
      --  Subject Key ID: non-empty OCTET STRING consuming exact extnValue
      Open_Ext_TLV (DER, TAG_OCTETSTRING, False, Body_Pos, Body_End, Env_OK);
      if not Env_OK then
         Bad_Ext_Content := True;
         Bad_DER := True;
         return;
      end if;
      S_Subject_Key_ID :=
        (First => Body_Pos, Last => Body_End - 1, Present => True);
      Consumed_End := Body_End;
   end Parse_Ext_SKID;

   procedure Parse_Ext_AKID
     (DER                 : in     Byte_Seq;
      Is_Critical         : in     Boolean;
      S_Auth_Key_ID       : in out Span;
      S_AKID_Serial       : in out Span;
      AKID_Missing_Key_ID : in out Boolean;
      AKID_Has_Issuer     : in out Boolean;
      Bad_AKID            : in out Boolean;
      Bad_Ext_Criticality : in out Boolean;
      Bad_Ext_Content     : in out Boolean;
      Bad_DER             : in out Boolean;
      Consumed_End        :    out N32;
      Valid               : in out Boolean)
   with Pre  => DER'Length > 0 and then DER'Last < N32'Last,
        Post => (if Bad_Ext_Content'Old then Bad_Ext_Content)
                and then (if Bad_DER'Old then Bad_DER)
                and then (if Valid and then not Bad_Ext_Content
                            and then not Bad_DER and then not Bad_AKID
                          then Consumed_End = DER'Last + 1)
   is
      P         : N32;
      Inner_End : N32;
      Env_OK    : Boolean;
   begin
      Consumed_End := DER'First;
      if not Valid then return; end if;
      --  RFC 5280 §4.2.1.1: AKID MUST NOT be critical
      if Is_Critical then
         Bad_Ext_Criticality := True;
      end if;
      --  Authority Key ID: SEQUENCE consuming exact extnValue
      Open_Ext_TLV (DER, TAG_SEQUENCE, True, P, Inner_End, Env_OK);
      if not Env_OK then
         Bad_Ext_Content := True;
         Bad_DER := True;
         return;
      end if;
      if P = Inner_End then
         AKID_Missing_Key_ID := True;
         Consumed_End := Inner_End;
         return;
      end if;
      declare
         Has_Key_ID  : Boolean := False;
         Has_Issuer  : Boolean := False;
         Has_Serial2 : Boolean := False;
         Scan_Pos    : N32 := P;
      begin
         while Valid and then Scan_Pos < Inner_End and then Scan_Pos <= DER'Last loop
            pragma Loop_Invariant (Scan_Pos in DER'Range);
            pragma Loop_Invariant (if Bad_Ext_Content'Loop_Entry then Bad_Ext_Content);
            pragma Loop_Invariant (if Bad_DER'Loop_Entry then Bad_DER);
            declare
               AKID_Tag  : constant Byte := DER (Scan_Pos);
               AKID_TLen : N32;
            begin
               if AKID_Tag = AKID_TAG_KEY_ID then
                  if Has_Key_ID or else Has_Issuer or else Has_Serial2 then
                     Bad_AKID := True;
                  end if;
                  Has_Key_ID := True;
               elsif AKID_Tag = AKID_TAG_ISSUER then
                  if Has_Issuer or else Has_Serial2 then
                     Bad_AKID := True;
                  end if;
                  Has_Issuer := True;
               elsif AKID_Tag = AKID_TAG_SERIAL then
                  if Has_Serial2 then
                     Bad_AKID := True;
                  end if;
                  Has_Serial2 := True;
               else
                  Bad_AKID := True;
               end if;
               Scan_Pos := Scan_Pos + 1;
               if Scan_Pos > DER'Last then
                  Bad_DER := True;
                  exit;
               end if;
               Parse_Length (DER, Scan_Pos, AKID_TLen, Valid);
               if not Valid then exit; end if;
               if not Can_Read (DER, Scan_Pos, AKID_TLen)
                 or else Scan_Pos + AKID_TLen > Inner_End
               then
                  Bad_DER := True;
                  exit;
               end if;
               if AKID_Tag = AKID_TAG_KEY_ID then
                  if AKID_TLen = 0 then
                     Bad_AKID := True;
                  else
                     S_Auth_Key_ID :=
                       (First => Scan_Pos, Last => Scan_Pos + AKID_TLen - 1, Present => True);
                  end if;
               elsif AKID_Tag = AKID_TAG_SERIAL then
                  if AKID_TLen = 0
                    or else not Is_Minimal_DER_Integer (DER, Scan_Pos, AKID_TLen)
                  then
                     Bad_AKID := True;
                  else
                     S_AKID_Serial :=
                       (First => Scan_Pos, Last => Scan_Pos + AKID_TLen - 1, Present => True);
                  end if;
               elsif AKID_Tag = AKID_TAG_ISSUER then
                  if AKID_TLen = 0 then
                     Bad_AKID := True;
                  else
                     declare
                        GN_Scan : N32 := Scan_Pos;
                        GN_End  : constant N32 := Scan_Pos + AKID_TLen;
                        GN_OK   : Boolean := True;
                     begin
                        while GN_OK and then GN_Scan < GN_End and then GN_Scan <= DER'Last loop
                           pragma Loop_Invariant (GN_Scan in DER'Range);
                           declare
                              GT : constant Byte := DER (GN_Scan);
                              GL : N32;
                           begin
                              if not (GT in 16#80# .. 16#88# | 16#A0# .. 16#A8#) then
                                 Bad_AKID := True;
                                 exit;
                              end if;
                              GN_Scan := GN_Scan + 1;
                              if GN_Scan > DER'Last then
                                 Bad_AKID := True;
                                 exit;
                              end if;
                              Parse_Length (DER, GN_Scan, GL, GN_OK);
                              if not GN_OK or else not Can_Read (DER, GN_Scan, GL)
                                or else GN_Scan + GL > GN_End
                              then
                                 Bad_AKID := True;
                                 exit;
                              end if;
                              if GT = GN_IP_ADDRESS and then GL /= 4 and then GL /= 16 then
                                 Bad_AKID := True;
                              end if;
                              GN_Scan := GN_Scan + GL;
                           end;
                        end loop;
                        if not GN_OK or else GN_Scan /= GN_End then
                           Bad_AKID := True;
                        end if;
                     end;
                  end if;
               end if;
               Scan_Pos := Scan_Pos + AKID_TLen;
            end;
         end loop;
         if Valid and then Scan_Pos /= Inner_End then
            Bad_DER := True;
         end if;
         if not Has_Key_ID then
            AKID_Missing_Key_ID := True;
         end if;
         if Has_Issuer /= Has_Serial2 then
            Bad_AKID := True;
         end if;
         AKID_Has_Issuer := Has_Issuer;
         Consumed_End := Scan_Pos;
      end;
   end Parse_Ext_AKID;

   --  Check a userNotice qualifier for BMPString or control chars.
   --  P should point at the UserNotice SEQUENCE.
   procedure Check_User_Notice
     (DER : in     Byte_Seq;
      P   : in     N32;
      Lim : in     N32;
      Bad : in out Boolean)
   with Pre => DER'Length > 0 and DER'Last < N32'Last and P >= DER'First
   is
      UP     : N32;
      UL     : N32;
      UE     : N32;
      OK     : Boolean := True;
   begin
      if P > DER'Last or else DER (P) /= TAG_SEQUENCE then
         return;
      end if;
      UP := P;
      Parse_Sequence (DER, UP, UL, OK);
      if not OK or else UL = 0 or else not Can_Read (DER, UP, UL) then
         return;
      end if;
      UE := UP + UL;
      if UE > Lim then
         UE := Lim;
      end if;

      --  Walk elements inside UserNotice SEQUENCE
      while OK and then UP < UE and then UP <= DER'Last loop
         pragma Loop_Invariant (UP in DER'Range);
         declare
            Tag : constant Byte := DER (UP);
            TL  : N32;
         begin
            UP := UP + 1;
            if UP > DER'Last then exit; end if;
            Parse_Length (DER, UP, TL, OK);
            if not OK then exit; end if;

            --  RFC 5280: explicitText MUST NOT use BMPString
            if Tag = 16#1E# then
               Bad := True;
            end if;

            --  RFC 5280: explicitText SHOULD NOT have control chars
            if Tag = 16#0C# and then TL > 0
               and then Can_Read (DER, UP, TL)
            then
               for K in N32 range 0 .. TL - 1 loop
                  pragma Loop_Invariant (UP + K <= DER'Last);
                  if DER (UP + K) < 16#20#
                     and then DER (UP + K) /= 16#09#
                     and then DER (UP + K) /= 16#0A#
                     and then DER (UP + K) /= 16#0D#
                  then
                     Bad := True;
                  end if;
               end loop;
            end if;

            Skip (DER, UP, TL, OK);
            if not OK then exit; end if;
         end;
      end loop;
   end Check_User_Notice;

   procedure Parse_Ext_Cert_Policies
     (DER                   : in     Byte_Seq;
      Is_Critical           : in     Boolean;
      Unhandled_Crit_Policy : in out Boolean;
      Ext_Unknown_Critical  : in out Boolean;
      Bad_Cert_Policy       : in out Boolean;
      Bad_Ext_Content       : in out Boolean;
      Bad_DER               : in out Boolean;
      Consumed_End          :    out N32;
      Valid                 : in out Boolean)
   with Pre  => DER'Length > 0 and then DER'Last < N32'Last
                and then (not Unhandled_Crit_Policy or else Ext_Unknown_Critical),
        Post => (not Unhandled_Crit_Policy or else Ext_Unknown_Critical)
                and then (if Bad_Ext_Content'Old then Bad_Ext_Content)
                and then (if Bad_DER'Old then Bad_DER)
                and then (if Valid and then Is_Critical then Ext_Unknown_Critical)
                and then (if Valid and then not Bad_Ext_Content and then not Bad_DER
                          then Consumed_End = DER'Last + 1)
   is
      P         : N32;
      Inner_End : N32;
      Env_OK    : Boolean;
   begin
      Consumed_End := DER'First;
      if not Valid then return; end if;
      --  RFC 5280 §4.2: We do not execute §6.1 certificate policy tree
      --  processing, so a critical certificatePolicies extension MUST fail
      --  closed as an unhandled critical extension.
      if Is_Critical then
         Unhandled_Crit_Policy := True;
         Ext_Unknown_Critical := True;
      end if;
      --  RFC 5280 §4.2.1.4: Certificate Policies
      --  SEQUENCE SIZE (1..MAX) OF PolicyInformation
      Open_Ext_TLV (DER, TAG_SEQUENCE, False, P, Inner_End, Env_OK);
      if not Env_OK then
         Bad_Ext_Content := True;
         return;
      end if;
      declare
         --  Track up to 32 policy OIDs
         --  for duplicate detection (fail closed on overflow)
         Max_Policy_OIDs : constant := 32;
         type OID_Rec is record
            Start : N32 := 0;
            Len   : N32 := 0;
         end record;
         type OID_Arr is array (1 .. Max_Policy_OIDs) of OID_Rec;
         Seen_OIDs  : OID_Arr := (others => (0, 0));
         Seen_Count : Natural range 0 .. Max_Policy_OIDs := 0;
      begin
         while Valid and then P < Inner_End and then P <= DER'Last loop
            pragma Loop_Invariant (P in DER'Range);
            pragma Loop_Invariant (not Unhandled_Crit_Policy or else Ext_Unknown_Critical);
            pragma Loop_Invariant (if Bad_Ext_Content'Loop_Entry then Bad_Ext_Content);
            pragma Loop_Invariant (if Bad_DER'Loop_Entry then Bad_DER);
            pragma Loop_Invariant (if Is_Critical then Ext_Unknown_Critical);
            --  Each PolicyInformation is a SEQUENCE { OID, qualifiers? }
            if DER (P) /= TAG_SEQUENCE then
               Bad_Ext_Content := True;
               exit;
            end if;
            declare
               PI_Len   : N32;
               PI_End   : N32;
               PO_Len   : N32 := 0;
               PO_Start : N32 := 0;
            begin
               Parse_Sequence (DER, P, PI_Len, Valid);
               if not Valid then exit; end if;
               if PI_Len = 0
                  or else not Can_Read (DER, P, PI_Len)
                  or else P + PI_Len > Inner_End
               then
                  Bad_Ext_Content := True;
                  exit;
               end if;
               PI_End := P + PI_Len;
               --  Policy OID is mandatory
               if P >= PI_End or else P > DER'Last or else DER (P) /= TAG_OID then
                  Bad_Ext_Content := True;
                  exit;
               end if;
               P := P + 1;
               if P > DER'Last then
                  Valid := False;
                  exit;
               end if;
               Parse_Length (DER, P, PO_Len, Valid);
               if not Valid then exit; end if;
               if PO_Len = 0
                  or else not Can_Read (DER, P, PO_Len)
                  or else P + PO_Len > PI_End
               then
                  Bad_Ext_Content := True;
                  exit;
               end if;
               PO_Start := P;
               if not Is_Canonical_DER_OID (DER, PO_Start, PO_Len) then
                  Bad_DER := True;
               end if;
               --  Check for duplicate policy OID
               for I in 1 .. Seen_Count loop
                  pragma Loop_Invariant (if Bad_Ext_Content'Loop_Entry then Bad_Ext_Content);
                  pragma Loop_Invariant (if Bad_DER'Loop_Entry then Bad_DER);
                  if Seen_OIDs (I).Len = PO_Len
                     and then Can_Read (DER, Seen_OIDs (I).Start, PO_Len)
                     and then PO_Len - 1 <= DER'Last - PO_Start
                     and then PO_Len - 1 <= DER'Last - Seen_OIDs (I).Start
                  then
                     declare
                        Match : Boolean := True;
                     begin
                        for J in N32 range 0 .. PO_Len - 1 loop
                           pragma Loop_Invariant (J <= PO_Len - 1);
                           if DER (PO_Start + J) /= DER (Seen_OIDs (I).Start + J) then
                              Match := False;
                           end if;
                        end loop;
                        if Match then
                           Bad_Cert_Policy := True;
                        end if;
                     end;
                  end if;
               end loop;
               --  Record this OID (fail closed if cap exceeded)
               if Seen_Count < Max_Policy_OIDs then
                  Seen_Count := Seen_Count + 1;
                  Seen_OIDs (Seen_Count) := (Start => PO_Start, Len => PO_Len);
               else
                  Bad_Cert_Policy := True;
               end if;
               P := P + PO_Len;

               --  Optional policyQualifiers SEQUENCE SIZE (1..MAX)
               if P < PI_End then
                  declare
                     Is_Any : constant Boolean :=
                       OID_Match (DER, PO_Start, PO_Len, OID_ANY_POLICY);
                     QS_Len : N32;
                     QS_End : N32;
                  begin
                     if P > DER'Last or else DER (P) /= TAG_SEQUENCE then
                        Bad_Ext_Content := True;
                        exit;
                     end if;
                     Parse_Sequence (DER, P, QS_Len, Valid);
                     if not Valid then exit; end if;
                     if QS_Len = 0
                        or else not Can_Read (DER, P, QS_Len)
                        or else P + QS_Len /= PI_End
                     then
                        Bad_Ext_Content := True;
                        exit;
                     end if;
                     QS_End := P + QS_Len;
                     --  Each PolicyQualifierInfo ::= SEQUENCE { OID, qualifier }
                     while Valid and then P < QS_End and then P <= DER'Last loop
                        pragma Loop_Invariant (P in DER'Range);
                        pragma Loop_Invariant (not Unhandled_Crit_Policy or else Ext_Unknown_Critical);
                        pragma Loop_Invariant (if Bad_Ext_Content'Loop_Entry then Bad_Ext_Content);
                        pragma Loop_Invariant (if Bad_DER'Loop_Entry then Bad_DER);
                        pragma Loop_Invariant (if Is_Critical then Ext_Unknown_Critical);
                        if DER (P) /= TAG_SEQUENCE then
                           Bad_Ext_Content := True;
                           exit;
                        end if;
                        declare
                           PQ_Len  : N32;
                           PQ_End  : N32;
                           QOL     : N32;
                           QOS     : N32;
                           Is_CPS  : Boolean := False;
                           Is_UNot : Boolean := False;
                           Q_OK    : Boolean := True;
                           Q_Scan  : N32;
                        begin
                           Parse_Sequence (DER, P, PQ_Len, Valid);
                           if not Valid then exit; end if;
                           if PQ_Len = 0
                              or else not Can_Read (DER, P, PQ_Len)
                              or else P + PQ_Len > QS_End
                           then
                              Bad_Ext_Content := True;
                              exit;
                           end if;
                           PQ_End := P + PQ_Len;
                           --  Mandatory PolicyQualifierId OID
                           if P >= PQ_End or else P > DER'Last or else DER (P) /= TAG_OID then
                              Bad_Ext_Content := True;
                              exit;
                           end if;
                           P := P + 1;
                           if P > DER'Last then
                              Valid := False;
                              exit;
                           end if;
                           Parse_Length (DER, P, QOL, Valid);
                           if not Valid then exit; end if;
                           if QOL = 0
                              or else not Can_Read (DER, P, QOL)
                              or else P + QOL > PQ_End
                           then
                              Bad_Ext_Content := True;
                              exit;
                           end if;
                           QOS := P;
                           if not Is_Canonical_DER_OID (DER, QOS, QOL) then
                              Bad_DER := True;
                           end if;
                           Is_CPS := OID_Match (DER, QOS, QOL, OID_QT_CPS);
                           Is_UNot := OID_Match (DER, QOS, QOL, OID_QT_UNOTICE);
                           P := P + QOL;

                           --  anyPolicy only permits id-qt-cps and id-qt-unotice
                           if Is_Any and then not Is_CPS and then not Is_UNot then
                              Bad_Cert_Policy := True;
                           end if;

                           --  Mandatory single qualifier TLV consuming exact P .. PQ_End
                           if P >= PQ_End or else P > DER'Last then
                              Bad_Ext_Content := True;
                              exit;
                           end if;
                           if Is_CPS and then DER (P) /= TAG_IA5STRING then
                              Bad_Ext_Content := True;
                              exit;
                           end if;
                           if Is_UNot then
                              if DER (P) /= TAG_SEQUENCE then
                                 Bad_Ext_Content := True;
                                 exit;
                              end if;
                              Check_User_Notice (DER, P, PQ_End, Bad_Cert_Policy);
                           end if;
                           Q_Scan := P;
                           Skip_TLV (DER, Q_Scan, Q_OK);
                           if not Q_OK or else Q_Scan /= PQ_End then
                              Bad_Ext_Content := True;
                              exit;
                           end if;
                           P := PQ_End;
                        end;
                     end loop;
                     if Valid and then P /= QS_End then
                        Bad_Ext_Content := True;
                        exit;
                     end if;
                  end;
               end if;
               if Valid and then P /= PI_End then
                  Bad_Ext_Content := True;
                  exit;
               end if;
            end;
         end loop;
      end;
      if Valid and then P /= Inner_End then
         Bad_Ext_Content := True;
      end if;
      Consumed_End := P;
   end Parse_Ext_Cert_Policies;

   procedure Parse_Ext_EKU
     (DER                      : in     Byte_Seq;
      Is_Critical              : in     Boolean;
      Ext_Has_EKU              : in out Boolean;
      EKU_Is_Critical          : in out Boolean;
      EKU_Has_Server_Auth      : in out Boolean;
      EKU_Has_Client_Auth      : in out Boolean;
      EKU_Has_OCSP_Signing     : in out Boolean;
      EKU_Has_Code_Signing     : in out Boolean;
      EKU_Has_Email_Protection : in out Boolean;
      EKU_Has_Time_Stamping    : in out Boolean;
      EKU_Has_Precert_Signing  : in out Boolean;
      EKU_Has_Any              : in out Boolean;
      Bad_EKU_Content          : in out Boolean;
      Bad_DER                  : in out Boolean;
      Consumed_End             :    out N32;
      Valid                    : in out Boolean)
   with Pre  => DER'Length > 0 and then DER'Last < N32'Last,
        Post => (if Bad_DER'Old then Bad_DER)
                and then (if Valid and then not Bad_EKU_Content and then not Bad_DER
                          then Consumed_End = DER'Last + 1)
   is
      P         : N32;
      Inner_End : N32;
      Env_OK    : Boolean;
   begin
      Consumed_End := DER'First;
      if not Valid then return; end if;
      --  RFC 5280 §4.2.1.12: Extended Key Usage
      --  SEQUENCE SIZE (1..MAX) OF KeyPurposeId (OID)
      Ext_Has_EKU := True;
      EKU_Is_Critical := Is_Critical;
      Open_Ext_TLV (DER, TAG_SEQUENCE, False, P, Inner_End, Env_OK);
      if not Env_OK then
         Bad_EKU_Content := True;
         Bad_DER := True;
         return;
      end if;
      while Valid and then P < Inner_End and then P <= DER'Last loop
         pragma Loop_Invariant (P in DER'Range);
         pragma Loop_Invariant (if Bad_DER'Loop_Entry then Bad_DER);
         if DER (P) /= TAG_OID then
            Bad_EKU_Content := True;
            exit;
         end if;
         P := P + 1;
         if P > DER'Last then
            Valid := False;
            exit;
         end if;
         declare
            EKU_OLen  : N32;
            EKU_Start : N32;
         begin
            Parse_Length (DER, P, EKU_OLen, Valid);
            if not Valid then exit; end if;
            if EKU_OLen = 0
               or else not Can_Read (DER, P, EKU_OLen)
               or else P + EKU_OLen > Inner_End
            then
               Bad_EKU_Content := True;
               exit;
            end if;
            EKU_Start := P;
            if not Is_Canonical_DER_OID (DER, EKU_Start, EKU_OLen) then
               Bad_DER := True;
            end if;
            --  Track known EKU OIDs (mutually exclusive)
            if OID_Match (DER, EKU_Start, EKU_OLen, OID_KP_SERVER_AUTH) then
               EKU_Has_Server_Auth := True;
            elsif OID_Match (DER, EKU_Start, EKU_OLen, OID_KP_CLIENT_AUTH) then
               EKU_Has_Client_Auth := True;
            elsif OID_Match (DER, EKU_Start, EKU_OLen, OID_KP_OCSP_SIGNING) then
               EKU_Has_OCSP_Signing := True;
            elsif OID_Match (DER, EKU_Start, EKU_OLen, OID_KP_CODE_SIGNING) then
               EKU_Has_Code_Signing := True;
            elsif OID_Match (DER, EKU_Start, EKU_OLen, OID_KP_EMAIL_PROTECTION) then
               EKU_Has_Email_Protection := True;
            elsif OID_Match (DER, EKU_Start, EKU_OLen, OID_KP_TIME_STAMPING) then
               EKU_Has_Time_Stamping := True;
            elsif OID_Match (DER, EKU_Start, EKU_OLen, OID_CT_PRECERT_SIGNING) then
               EKU_Has_Precert_Signing := True;
            elsif OID_Match (DER, EKU_Start, EKU_OLen, OID_ANY_EKU) then
               EKU_Has_Any := True;
               --  anyEKU in critical EKU is invalid
               if Is_Critical then
                  Bad_EKU_Content := True;
               end if;
            end if;
            P := P + EKU_OLen;
         end;
      end loop;
      if Valid and then P /= Inner_End then
         Bad_EKU_Content := True;
      end if;
      Consumed_End := P;
   end Parse_Ext_EKU;

   procedure Parse_Ext_CRL_DP
     (DER          : in     Byte_Seq;
      Is_Critical  : in     Boolean;
      S_CRL_DP     : in out Span;
      Bad_CRL_DP   : in out Boolean;
      Bad_DER      : in out Boolean;
      Consumed_End :    out N32;
      Valid        : in out Boolean)
   with Pre  => DER'Length > 0 and then DER'Last < N32'Last,
        Post => (if Bad_DER'Old then Bad_DER)
                and then (if Valid and then not Bad_CRL_DP and then not Bad_DER
                          then Consumed_End = DER'Last + 1)
   is
      P         : N32;
      Inner_End : N32;
      Env_OK    : Boolean;
   begin
      Consumed_End := DER'First;
      if not Valid then return; end if;
      --  RFC 5280 §4.2.1.13: CRL Distribution Points SHOULD be non-critical
      if Is_Critical then
         Bad_CRL_DP := True;
      end if;
      --  Keep the whole value for issuingDistributionPoint matching
      S_CRL_DP := (First => DER'First, Last => DER'Last, Present => True);
      --  SEQUENCE SIZE (1..MAX) OF DistributionPoint consuming exact extnValue
      Open_Ext_TLV (DER, TAG_SEQUENCE, False, P, Inner_End, Env_OK);
      if not Env_OK then
         Bad_CRL_DP := True;
         Bad_DER := True;
         return;
      end if;
      while Valid and then P < Inner_End and then P <= DER'Last loop
         pragma Loop_Invariant (P in DER'Range);
         pragma Loop_Invariant (if Bad_DER'Loop_Entry then Bad_DER);
         if DER (P) /= TAG_SEQUENCE then
            Bad_CRL_DP := True;
            exit;
         end if;
         declare
            DP_Len      : N32;
            DP_End      : N32;
            Has_DP_Name : Boolean := False;
            Has_Reasons : Boolean := False;
            Has_Issuer2 : Boolean := False;
            DP_Scan     : N32;
         begin
            Parse_Sequence (DER, P, DP_Len, Valid);
            if not Valid then exit; end if;
            if not Can_Read (DER, P, DP_Len) or else P + DP_Len > Inner_End then
               Bad_CRL_DP := True;
               exit;
            end if;
            DP_End := P + DP_Len;
            DP_Scan := P;
            while Valid and then DP_Scan < DP_End and then DP_Scan <= DER'Last loop
               pragma Loop_Invariant (DP_Scan in DER'Range);
               pragma Loop_Invariant (if Bad_DER'Loop_Entry then Bad_DER);
               declare
                  DPT     : constant Byte := DER (DP_Scan);
                  DPT_Len : N32;
               begin
                  --  [0] distributionPoint, [1] reasons, [2] cRLIssuer in order
                  if DPT = 16#A0# then
                     if Has_DP_Name or else Has_Reasons or else Has_Issuer2 then
                        Bad_CRL_DP := True;
                     end if;
                     Has_DP_Name := True;
                  elsif DPT = 16#81# then
                     if Has_Reasons or else Has_Issuer2 then
                        Bad_CRL_DP := True;
                     end if;
                     Has_Reasons := True;
                  elsif DPT = 16#A2# then
                     if Has_Issuer2 then
                        Bad_CRL_DP := True;
                     end if;
                     Has_Issuer2 := True;
                  else
                     Bad_CRL_DP := True;
                  end if;
                  DP_Scan := DP_Scan + 1;
                  if DP_Scan > DER'Last then
                     Valid := False;
                     exit;
                  end if;
                  Parse_Length (DER, DP_Scan, DPT_Len, Valid);
                  if not Valid then exit; end if;
                  if not Can_Read (DER, DP_Scan, DPT_Len)
                     or else DP_Scan + DPT_Len > DP_End
                  then
                     Bad_CRL_DP := True;
                     exit;
                  end if;
                  DP_Scan := DP_Scan + DPT_Len;
               end;
            end loop;
            if Valid and then DP_Scan /= DP_End then
               Bad_CRL_DP := True;
               exit;
            end if;
            --  Reasons-only check (RFC 5280 §4.2.1.13)
            if Has_Reasons and then not Has_DP_Name and then not Has_Issuer2 then
               Bad_CRL_DP := True;
            end if;
            P := DP_End;
         end;
      end loop;
      if Valid and then P /= Inner_End then
         Bad_CRL_DP := True;
      end if;
      Consumed_End := P;
   end Parse_Ext_CRL_DP;

   --  RFC 5280 §4.2.1.10: NameConstraints ::= SEQUENCE {
   --     permittedSubtrees [0] GeneralSubtrees OPTIONAL,
   --     excludedSubtrees  [1] GeneralSubtrees OPTIONAL }
   --  Fail closed on wrong outer tag, truncated/oversized length, reordered
   --  [1]/[0], unknown tags, trailing bytes, or empty subtrees.
   procedure Parse_Ext_Name_Constraints
     (DER         : in     Byte_Seq;
      Is_Critical : in     Boolean;
      C           : in out Certificate)
   with Pre  => DER'Length > 0 and DER'Last < N32'Last
                and Cert_Parse_Invariant (C),
        Post => C.Has_Name_Constraints
                and then Cert_Parse_Invariant (C)
                and then Span_In_Range (C.S_Permitted_Subtrees, DER'Last)
                and then Span_In_Range (C.S_Excluded_Subtrees, DER'Last)
   is
      Val_End : constant N32 := DER'Last + 1;
      NC_Len  : N32;
      NC_End  : N32;
      NC_P    : N32 := DER'First;
      NC_OK   : Boolean := True;
   begin
      C.Has_Name_Constraints := True;
      if not Is_Critical then
         C.NC_Noncritical := True;
      end if;

      C.S_Permitted_Subtrees := (0, 0, False);
      C.S_Excluded_Subtrees  := (0, 0, False);

      if DER'Length < 2 or else DER (NC_P) /= TAG_SEQUENCE then
         C.Bad_Ext_Content := True;
         C.Bad_DER := True;
         return;
      end if;

      Parse_Sequence (DER, NC_P, NC_Len, NC_OK);
      if not NC_OK
        or else not Can_Read (DER, NC_P, NC_Len)
        or else NC_P + NC_Len /= Val_End
      then
         C.Bad_Ext_Content := True;
         C.Bad_DER := True;
         return;
      end if;

      NC_End := NC_P + NC_Len;

      --  Optional [0] permittedSubtrees (must precede [1])
      if NC_P < NC_End and then DER (NC_P) = NC_PERMITTED then
         declare
            PT_Len : N32;
         begin
            NC_P := NC_P + 1;
            if NC_P >= NC_End then
               C.Bad_Ext_Content := True;
               C.Bad_DER := True;
               return;
            end if;
            Parse_Length (DER, NC_P, PT_Len, NC_OK);
            if not NC_OK
              or else NC_P > NC_End
              or else PT_Len = 0
              or else PT_Len > NC_End - NC_P
              or else not Can_Read (DER, NC_P, PT_Len)
            then
               C.Bad_Ext_Content := True;
               C.Bad_DER := True;
               return;
            end if;
            C.S_Permitted_Subtrees :=
              (First   => NC_P,
               Last    => NC_P + PT_Len - 1,
               Present => True);
            NC_P := NC_P + PT_Len;
         end;
      end if;

      --  Optional [1] excludedSubtrees
      if NC_P < NC_End and then DER (NC_P) = NC_EXCLUDED then
         declare
            ET_Len : N32;
         begin
            NC_P := NC_P + 1;
            if NC_P >= NC_End then
               C.Bad_Ext_Content := True;
               C.Bad_DER := True;
               return;
            end if;
            Parse_Length (DER, NC_P, ET_Len, NC_OK);
            if not NC_OK
              or else NC_P > NC_End
              or else ET_Len = 0
              or else ET_Len > NC_End - NC_P
              or else not Can_Read (DER, NC_P, ET_Len)
            then
               C.Bad_Ext_Content := True;
               C.Bad_DER := True;
               return;
            end if;
            C.S_Excluded_Subtrees :=
              (First   => NC_P,
               Last    => NC_P + ET_Len - 1,
               Present => True);
            NC_P := NC_P + ET_Len;
         end;
      end if;

      --  Exact consumption: rejects reordered [1]/[0], unknown tags, and
      --  trailing bytes inside the NameConstraints SEQUENCE.
      if NC_P /= NC_End then
         C.Bad_Ext_Content := True;
         C.Bad_DER := True;
         return;
      end if;

      --  RFC 5280 §4.2.1.10: NameConstraints MUST have at least one subtree.
      --  Dispatch_Extension validates Valid_General_Subtrees against the full
      --  DER buffer immediately after return to establish NC_Invariant.
      if not C.S_Permitted_Subtrees.Present
        and then not C.S_Excluded_Subtrees.Present
      then
         C.Bad_Ext_Content := True;
         C.Bad_DER := True;
      end if;
   end Parse_Ext_Name_Constraints;

   procedure Parse_Ext_Inhibit_Any_Policy
     (DER                   : in     Byte_Seq;
      Is_Critical           : in     Boolean;
      Unhandled_Crit_Policy : in out Boolean;
      Ext_Unknown_Critical  : in out Boolean;
      Bad_Ext_Criticality   : in out Boolean;
      Bad_Ext_Content       : in out Boolean;
      Bad_Inhibit_Value     : in out Boolean;
      Consumed_End          :    out N32;
      Valid                 : in out Boolean)
   with Pre  => DER'Length > 0 and then DER'Last < N32'Last
                and then (not Unhandled_Crit_Policy or else Ext_Unknown_Critical),
        Post => (not Unhandled_Crit_Policy or else Ext_Unknown_Critical)
                and then (if Bad_Ext_Content'Old then Bad_Ext_Content)
                and then (if Valid and then not Bad_Ext_Content
                          then Consumed_End = DER'Last + 1)
   is
      Body_Pos : N32;
      Body_End : N32;
      Env_OK   : Boolean;
   begin
      Consumed_End := DER'First;
      if not Valid then return; end if;
      --  RFC 5280 §4.2 / §4.2.1.14: MUST be critical, and we do not execute
      --  §6.1 policy processing, so reject when critical.
      if Is_Critical then
         Unhandled_Crit_Policy := True;
         Ext_Unknown_Critical := True;
      else
         Bad_Ext_Criticality := True;
      end if;
      --  RFC 5280 §4.2.1.14: value is INTEGER (0..MAX) consuming exact extnValue
      Open_Ext_TLV (DER, TAG_INTEGER, False, Body_Pos, Body_End, Env_OK);
      if not Env_OK then
         Bad_Ext_Content := True;
         return;
      end if;
      if DER (Body_Pos) >= 16#80# then
         Bad_Inhibit_Value := True;
      end if;
      Consumed_End := Body_End;
   end Parse_Ext_Inhibit_Any_Policy;

   procedure Parse_Ext_Policy_Constraints
     (DER                   : in     Byte_Seq;
      Is_Critical           : in     Boolean;
      Unhandled_Crit_Policy : in out Boolean;
      Ext_Unknown_Critical  : in out Boolean;
      Bad_Ext_Criticality   : in out Boolean;
      Bad_Ext_Content       : in out Boolean;
      Consumed_End          :    out N32)
   with Pre  => DER'Length > 0 and then DER'Last < N32'Last
                and then (not Unhandled_Crit_Policy or else Ext_Unknown_Critical),
        Post => (not Unhandled_Crit_Policy or else Ext_Unknown_Critical)
                and then (if Bad_Ext_Content'Old then Bad_Ext_Content)
                and then (if not Bad_Ext_Content then Consumed_End = DER'Last + 1)
   is
      P        : N32;
      Body_End : N32;
      Env_OK   : Boolean;
      OK       : Boolean := True;
      Has_Req  : Boolean := False;
      Has_Inh  : Boolean := False;
   begin
      Consumed_End := DER'First;
      --  RFC 5280 §4.2 / §4.2.1.11: PolicyConstraints MUST be critical,
      --  and we do not enforce §6.1 policy constraints.
      if Is_Critical then
         Unhandled_Crit_Policy := True;
         Ext_Unknown_Critical := True;
      else
         Bad_Ext_Criticality := True;
      end if;
      --  RFC 5280 §4.2.1.11: MUST be non-empty SEQUENCE consuming exact Val_Len
      Open_Ext_TLV (DER, TAG_SEQUENCE, False, P, Body_End, Env_OK);
      if not Env_OK then
         Bad_Ext_Content := True;
         return;
      end if;
      while OK and then P < Body_End and then P <= DER'Last loop
         pragma Loop_Invariant (P in DER'Range);
         pragma Loop_Invariant (not Unhandled_Crit_Policy or else Ext_Unknown_Critical);
         pragma Loop_Invariant (if Bad_Ext_Content'Loop_Entry then Bad_Ext_Content);
         declare
            Tag   : constant Byte := DER (P);
            F_Len : N32;
         begin
            if Tag = 16#80# and then not Has_Req and then not Has_Inh then
               Has_Req := True;
            elsif Tag = 16#81# and then not Has_Inh then
               Has_Inh := True;
            else
               Bad_Ext_Content := True;
               exit;
            end if;
            P := P + 1;
            if P > DER'Last then
               Bad_Ext_Content := True;
               exit;
            end if;
            Parse_Length (DER, P, F_Len, OK);
            if not OK or else F_Len = 0
               or else not Can_Read (DER, P, F_Len)
               or else P + F_Len > Body_End
            then
               Bad_Ext_Content := True;
               exit;
            end if;
            P := P + F_Len;
         end;
      end loop;
      if not OK or else P /= Body_End then
         Bad_Ext_Content := True;
      end if;
      Consumed_End := P;
   end Parse_Ext_Policy_Constraints;

   procedure Parse_Ext_Policy_Mappings
     (DER                   : in     Byte_Seq;
      Is_Critical           : in     Boolean;
      Unhandled_Crit_Policy : in out Boolean;
      Ext_Unknown_Critical  : in out Boolean;
      Bad_Ext_Content       : in out Boolean;
      Consumed_End          :    out N32)
   with Pre  => DER'Length > 0 and then DER'Last < N32'Last
                and then (not Unhandled_Crit_Policy or else Ext_Unknown_Critical),
        Post => (not Unhandled_Crit_Policy or else Ext_Unknown_Critical)
                and then (if Bad_Ext_Content'Old then Bad_Ext_Content)
                and then (if not Bad_Ext_Content then Consumed_End = DER'Last + 1)
   is
      P        : N32;
      Body_End : N32;
      Env_OK   : Boolean;
      OK       : Boolean := True;
   begin
      Consumed_End := DER'First;
      --  RFC 5280 §4.2 / §4.2.1.5: We do not enforce policyMappings in §6.1
      --  path validation, so reject when marked critical.
      if Is_Critical then
         Unhandled_Crit_Policy := True;
         Ext_Unknown_Critical := True;
      end if;
      --  RFC 5280 §4.2.1.5: SEQUENCE SIZE (1..MAX) OF SEQUENCE { OID, OID }
      Open_Ext_TLV (DER, TAG_SEQUENCE, False, P, Body_End, Env_OK);
      if not Env_OK then
         Bad_Ext_Content := True;
         return;
      end if;
      while OK and then P < Body_End and then P <= DER'Last loop
         pragma Loop_Invariant (P in DER'Range);
         pragma Loop_Invariant (not Unhandled_Crit_Policy or else Ext_Unknown_Critical);
         pragma Loop_Invariant (if Bad_Ext_Content'Loop_Entry then Bad_Ext_Content);
         if DER (P) /= TAG_SEQUENCE then
            Bad_Ext_Content := True;
            exit;
         end if;
         declare
            Pair_Len : N32;
            Pair_End : N32;
            O1_Len   : N32;
            O2_Len   : N32;
         begin
            Parse_Sequence (DER, P, Pair_Len, OK);
            if not OK or else Pair_Len = 0
               or else not Can_Read (DER, P, Pair_Len)
               or else P + Pair_Len > Body_End
            then
               Bad_Ext_Content := True;
               exit;
            end if;
            Pair_End := P + Pair_Len;
            --  issuerDomainPolicy OID
            if P >= Pair_End or else P > DER'Last or else DER (P) /= TAG_OID then
               Bad_Ext_Content := True;
               exit;
            end if;
            P := P + 1;
            if P > DER'Last then
               Bad_Ext_Content := True;
               exit;
            end if;
            Parse_Length (DER, P, O1_Len, OK);
            if not OK or else O1_Len = 0
               or else not Can_Read (DER, P, O1_Len)
               or else P + O1_Len > Pair_End
            then
               Bad_Ext_Content := True;
               exit;
            end if;
            P := P + O1_Len;
            --  subjectDomainPolicy OID
            if P >= Pair_End or else P > DER'Last or else DER (P) /= TAG_OID then
               Bad_Ext_Content := True;
               exit;
            end if;
            P := P + 1;
            if P > DER'Last then
               Bad_Ext_Content := True;
               exit;
            end if;
            Parse_Length (DER, P, O2_Len, OK);
            if not OK or else O2_Len = 0
               or else not Can_Read (DER, P, O2_Len)
               or else P + O2_Len /= Pair_End
            then
               Bad_Ext_Content := True;
               exit;
            end if;
            P := Pair_End;
         end;
      end loop;
      if not OK or else P /= Body_End then
         Bad_Ext_Content := True;
      end if;
      Consumed_End := P;
   end Parse_Ext_Policy_Mappings;

   procedure Parse_Ext_AIA
     (DER                 : in     Byte_Seq;
      Is_Critical         : in     Boolean;
      Bad_Ext_Criticality : in out Boolean;
      Bad_Ext_Content     : in out Boolean;
      Consumed_End        :    out N32)
   with Pre  => DER'Length > 0 and then DER'Last < N32'Last,
        Post => (if Bad_Ext_Content'Old then Bad_Ext_Content)
                and then (if not Bad_Ext_Content then Consumed_End = DER'Last + 1)
   is
      P        : N32;
      Body_End : N32;
      Env_OK   : Boolean;
      OK       : Boolean := True;
   begin
      Consumed_End := DER'First;
      --  RFC 5280 §4.2.2.1/§4.2.2.2: AIA/SIA MUST NOT be critical
      if Is_Critical then
         Bad_Ext_Criticality := True;
      end if;
      --  SEQUENCE SIZE (1..MAX) OF AccessDescription consuming exact extnValue
      Open_Ext_TLV (DER, TAG_SEQUENCE, False, P, Body_End, Env_OK);
      if not Env_OK then
         Bad_Ext_Content := True;
         return;
      end if;
      while OK and then P < Body_End and then P <= DER'Last loop
         pragma Loop_Invariant (P in DER'Range);
         pragma Loop_Invariant (if Bad_Ext_Content'Loop_Entry then Bad_Ext_Content);
         if DER (P) /= TAG_SEQUENCE then
            Bad_Ext_Content := True;
            exit;
         end if;
         declare
            AD_Len  : N32;
            AD_End  : N32;
            OID_Len : N32;
            GN_Tag  : Byte;
            GN_Len  : N32;
         begin
            Parse_Sequence (DER, P, AD_Len, OK);
            if not OK or else AD_Len = 0
               or else not Can_Read (DER, P, AD_Len)
               or else P + AD_Len > Body_End
            then
               Bad_Ext_Content := True;
               exit;
            end if;
            AD_End := P + AD_Len;
            --  accessMethod OBJECT IDENTIFIER
            if P >= AD_End or else P > DER'Last or else DER (P) /= TAG_OID then
               Bad_Ext_Content := True;
               exit;
            end if;
            P := P + 1;
            if P > DER'Last then
               Bad_Ext_Content := True;
               exit;
            end if;
            Parse_Length (DER, P, OID_Len, OK);
            if not OK or else OID_Len = 0
               or else not Can_Read (DER, P, OID_Len)
               or else not Is_Canonical_DER_OID (DER, P, OID_Len)
               or else P + OID_Len >= AD_End
            then
               Bad_Ext_Content := True;
               exit;
            end if;
            P := P + OID_Len;
            --  accessLocation GeneralName ([0]..[8])
            if P > DER'Last then
               Bad_Ext_Content := True;
               exit;
            end if;
            GN_Tag := DER (P);
            if not (GN_Tag in 16#80# .. 16#88# | 16#A0# .. 16#A8#) then
               Bad_Ext_Content := True;
               exit;
            end if;
            P := P + 1;
            if P > DER'Last then
               Bad_Ext_Content := True;
               exit;
            end if;
            Parse_Length (DER, P, GN_Len, OK);
            if not OK or else not Can_Read (DER, P, GN_Len)
               or else P + GN_Len /= AD_End
            then
               Bad_Ext_Content := True;
               exit;
            end if;
            --  IA5String GeneralNames ([1] rfc822Name, [2] dNSName, [6] URI)
            --  must be 7-bit ASCII.
            if GN_Tag in 16#81# | 16#82# | 16#86# and then GN_Len > 0 then
               for K in N32 range 0 .. GN_Len - 1 loop
                  pragma Loop_Invariant (if Bad_Ext_Content'Loop_Entry then Bad_Ext_Content);
                  pragma Loop_Invariant (P + K <= DER'Last);
                  if DER (P + K) >= 16#80# then
                     Bad_Ext_Content := True;
                  end if;
               end loop;
            end if;
            P := AD_End;
         end;
      end loop;
      if not OK or else P /= Body_End then
         Bad_Ext_Content := True;
      end if;
      Consumed_End := P;
   end Parse_Ext_AIA;

   procedure Parse_Ext_TLS_Feature
     (DER                 : in     Byte_Seq;
      Is_Critical         : in     Boolean;
      Requires_Staple     : in out Boolean;
      Bad_Ext_Criticality : in out Boolean;
      Bad_Ext_Content     : in out Boolean;
      Consumed_End        :    out N32)
   with Pre  => DER'Length > 0 and then DER'Last < N32'Last,
        Post => (if Bad_Ext_Content'Old then Bad_Ext_Content)
                and then (if not Bad_Ext_Content then Consumed_End = DER'Last + 1)
   is
      P        : N32;
      Body_End : N32;
      Env_OK   : Boolean;
      OK       : Boolean := True;
   begin
      Consumed_End := DER'First;
      --  RFC 7633 §3/§4.1: SEQUENCE OF INTEGER; MUST NOT be critical
      if Is_Critical then
         Bad_Ext_Criticality := True;
      end if;
      Open_Ext_TLV (DER, TAG_SEQUENCE, False, P, Body_End, Env_OK);
      if not Env_OK then
         Bad_Ext_Content := True;
         return;
      end if;
      while OK and then P < Body_End and then P <= DER'Last loop
         pragma Loop_Invariant (P in DER'Range);
         pragma Loop_Invariant (if Bad_Ext_Content'Loop_Entry then Bad_Ext_Content);
         if DER (P) /= TAG_INTEGER then
            Bad_Ext_Content := True;
            exit;
         end if;
         declare
            I_Len : N32;
         begin
            P := P + 1;
            if P > DER'Last then
               Bad_Ext_Content := True;
               exit;
            end if;
            Parse_Length (DER, P, I_Len, OK);
            if not OK or else I_Len = 0
               or else not Can_Read (DER, P, I_Len)
               or else P + I_Len > Body_End
               or else not Is_Minimal_DER_Integer (DER, P, I_Len)
            then
               Bad_Ext_Content := True;
               exit;
            end if;
            if I_Len = 1 and then DER (P) = 5 then
               Requires_Staple := True;
            end if;
            P := P + I_Len;
         end;
      end loop;
      if not OK or else P /= Body_End then
         Bad_Ext_Content := True;
      end if;
      Consumed_End := P;
   end Parse_Ext_TLS_Feature;

   procedure Check_Ext_End
     (Valid           : in     Boolean;
      Consumed_End    : in     N32;
      Val_End         : in     N32;
      Bad_Ext_Content : in out Boolean)
   with Post => (if Bad_Ext_Content'Old then Bad_Ext_Content)
   is
   begin
      if Valid and then Consumed_End /= Val_End then
         Bad_Ext_Content := True;
      end if;
   end Check_Ext_End;

   procedure Dispatch_Policy_And_Info_Extension
     (DER                   : in     Byte_Seq;
      OID_Start             : in     N32;
      OID_Len               : in     N32;
      Ext                   : in     Byte_Seq;
      Is_Critical           : in     Boolean;
      Unhandled_Crit_Policy : in out Boolean;
      Ext_Unknown_Critical  : in out Boolean;
      Bad_Ext_Criticality   : in out Boolean;
      Bad_Ext_Content       : in out Boolean;
      Bad_Inhibit_Value     : in out Boolean;
      Bad_Cert_Policy       : in out Boolean;
      Bad_DER               : in out Boolean;
      Requires_Staple       : in out Boolean;
      Ext_OCSP_NoCheck      : in out Boolean;
      Valid                 : in out Boolean)
   with Pre  => DER'First = 0 and then DER'Last < N32'Last
                and then Can_Read (DER, OID_Start, OID_Len)
                and then Ext'Length > 0 and then Ext'Last < N32'Last
                and then (not Unhandled_Crit_Policy or else Ext_Unknown_Critical),
        Post => (not Unhandled_Crit_Policy or else Ext_Unknown_Critical)
                and then (if Bad_Ext_Content'Old then Bad_Ext_Content)
                and then (if Bad_DER'Old then Bad_DER)
   is
      Val_End : constant N32 := Ext'Last + 1;
      Ext_End : N32;
   begin
      if not Valid then return; end if;

      if OID_Match (DER, OID_Start, OID_Len, OID_INHIBIT) then
         Parse_Ext_Inhibit_Any_Policy
           (DER                   => Ext,
            Is_Critical           => Is_Critical,
            Unhandled_Crit_Policy => Unhandled_Crit_Policy,
            Ext_Unknown_Critical  => Ext_Unknown_Critical,
            Bad_Ext_Criticality   => Bad_Ext_Criticality,
            Bad_Ext_Content       => Bad_Ext_Content,
            Bad_Inhibit_Value     => Bad_Inhibit_Value,
            Consumed_End          => Ext_End,
            Valid                 => Valid);
         Check_Ext_End (Valid, Ext_End, Val_End, Bad_Ext_Content);

      elsif OID_Match (DER, OID_Start, OID_Len, OID_POLICY_CONS) then
         Parse_Ext_Policy_Constraints
           (DER                   => Ext,
            Is_Critical           => Is_Critical,
            Unhandled_Crit_Policy => Unhandled_Crit_Policy,
            Ext_Unknown_Critical  => Ext_Unknown_Critical,
            Bad_Ext_Criticality   => Bad_Ext_Criticality,
            Bad_Ext_Content       => Bad_Ext_Content,
            Consumed_End          => Ext_End);
         Check_Ext_End (Valid, Ext_End, Val_End, Bad_Ext_Content);

      elsif OID_Match (DER, OID_Start, OID_Len, OID_POLICY_MAP) then
         Parse_Ext_Policy_Mappings
           (DER                   => Ext,
            Is_Critical           => Is_Critical,
            Unhandled_Crit_Policy => Unhandled_Crit_Policy,
            Ext_Unknown_Critical  => Ext_Unknown_Critical,
            Bad_Ext_Content       => Bad_Ext_Content,
            Consumed_End          => Ext_End);
         Check_Ext_End (Valid, Ext_End, Val_End, Bad_Ext_Content);

      elsif OID_Match (DER, OID_Start, OID_Len, OID_CERT_POLICIES) then
         Parse_Ext_Cert_Policies
           (DER                   => Ext,
            Is_Critical           => Is_Critical,
            Unhandled_Crit_Policy => Unhandled_Crit_Policy,
            Ext_Unknown_Critical  => Ext_Unknown_Critical,
            Bad_Cert_Policy       => Bad_Cert_Policy,
            Bad_Ext_Content       => Bad_Ext_Content,
            Bad_DER               => Bad_DER,
            Consumed_End          => Ext_End,
            Valid                 => Valid);
         Check_Ext_End (Valid, Ext_End, Val_End, Bad_Ext_Content);

      elsif OID_Match (DER, OID_Start, OID_Len, OID_CT_SCT_V) then
         --  RFC 6962 §3.3: SCT extension MUST NOT be critical
         if Is_Critical then
            Bad_Ext_Criticality := True;
         end if;
         declare
            SCT_Pos : N32;
            SCT_OK  : Boolean;
         begin
            Open_Ext_TLV (Ext, TAG_OCTETSTRING, False, SCT_Pos, Ext_End, SCT_OK);
            if not SCT_OK or else SCT_Pos >= Ext_End then
               Bad_Ext_Content := True;
            end if;
         end;

      elsif OID_Match (DER, OID_Start, OID_Len, OID_AIA)
         or else OID_Match (DER, OID_Start, OID_Len, OID_SIA)
      then
         Parse_Ext_AIA
           (DER                 => Ext,
            Is_Critical         => Is_Critical,
            Bad_Ext_Criticality => Bad_Ext_Criticality,
            Bad_Ext_Content     => Bad_Ext_Content,
            Consumed_End        => Ext_End);
         Check_Ext_End (Valid, Ext_End, Val_End, Bad_Ext_Content);

      elsif OID_Match (DER, OID_Start, OID_Len, OID_SUBJ_DIR_ATTR) then
         --  RFC 5280 §4.2.1.8: MUST NOT be critical; non-empty SEQUENCE
         if Is_Critical then
            Bad_Ext_Criticality := True;
         end if;
         declare
            SDA_Pos : N32;
            SDA_OK  : Boolean;
         begin
            Open_Ext_TLV (Ext, TAG_SEQUENCE, False, SDA_Pos, Ext_End, SDA_OK);
            if not SDA_OK or else SDA_Pos >= Ext_End then
               Bad_Ext_Content := True;
            end if;
         end;

      elsif OID_Match (DER, OID_Start, OID_Len, OID_TLS_FEATURE) then
         Parse_Ext_TLS_Feature
           (DER                 => Ext,
            Is_Critical         => Is_Critical,
            Requires_Staple     => Requires_Staple,
            Bad_Ext_Criticality => Bad_Ext_Criticality,
            Bad_Ext_Content     => Bad_Ext_Content,
            Consumed_End        => Ext_End);
         Check_Ext_End (Valid, Ext_End, Val_End, Bad_Ext_Content);

      elsif OID_Match (DER, OID_Start, OID_Len, OID_OCSP_NOCHECK) then
         --  RFC 6960 4.2.2.2.1: id-pkix-ocsp-nocheck value is NULL (05 00).
         if Ext'Length = 2
            and then Ext (Ext'First) = 16#05#
            and then Ext (Ext'First + 1) = 16#00#
         then
            Ext_OCSP_NoCheck := True;
         else
            Bad_Ext_Content := True;
         end if;

      else
         --  Unknown extension
         if Is_Critical then
            Ext_Unknown_Critical := True;
         end if;
      end if;
   end Dispatch_Policy_And_Info_Extension;

   procedure Handle_Empty_Extension
     (DER         : in     Byte_Seq;
      OID_Start   : in     N32;
      OID_Len     : in     N32;
      Is_Critical : in     Boolean;
      C           : in out Certificate)
   with Pre  => DER'First = 0 and then DER'Last < N32'Last
                and then Can_Read (DER, OID_Start, OID_Len)
                and then Cert_Parse_Invariant (C)
                and then NC_Invariant (DER, C),
        Post => Cert_Parse_Invariant (C)
                and then NC_Invariant (DER, C)
   is
   begin
      C.Bad_Ext_Content := True;
      if OID_Match (DER, OID_Start, OID_Len, OID_NAME_CONS) then
         C.Has_Name_Constraints := True;
         C.Bad_DER := True;
      elsif Is_Critical then
         if OID_Match (DER, OID_Start, OID_Len, OID_INHIBIT)
           or else OID_Match (DER, OID_Start, OID_Len, OID_POLICY_CONS)
           or else OID_Match (DER, OID_Start, OID_Len, OID_POLICY_MAP)
           or else OID_Match (DER, OID_Start, OID_Len, OID_CERT_POLICIES)
         then
            C.Unhandled_Crit_Policy := True;
            C.Ext_Unknown_Critical := True;
         elsif not (OID_Match (DER, OID_Start, OID_Len, OID_SAN)
                    or else OID_Match (DER, OID_Start, OID_Len, OID_BASIC)
                    or else OID_Match (DER, OID_Start, OID_Len, OID_KEY_USAGE)
                    or else OID_Match (DER, OID_Start, OID_Len, OID_SKID)
                    or else OID_Match (DER, OID_Start, OID_Len, OID_AKID)
                    or else OID_Match (DER, OID_Start, OID_Len, OID_EKU)
                    or else OID_Match (DER, OID_Start, OID_Len, OID_CRL_DP)
                    or else OID_Match (DER, OID_Start, OID_Len, OID_CT_SCT_V)
                    or else OID_Match (DER, OID_Start, OID_Len, OID_AIA)
                    or else OID_Match (DER, OID_Start, OID_Len, OID_SIA)
                    or else OID_Match (DER, OID_Start, OID_Len, OID_SUBJ_DIR_ATTR)
                    or else OID_Match (DER, OID_Start, OID_Len, OID_TLS_FEATURE)
                    or else OID_Match (DER, OID_Start, OID_Len, OID_OCSP_NOCHECK))
         then
            C.Ext_Unknown_Critical := True;
         end if;
      end if;
   end Handle_Empty_Extension;

   procedure Dispatch_Extension
     (DER         : in     Byte_Seq;
      OID_Start   : in     N32;
      OID_Len     : in     N32;
      Pos         : in     N32;
      Val_Len     : in     N32;
      Is_Critical : in     Boolean;
      C           : in out Certificate;
      Valid       : in out Boolean)
   with Pre  => DER'First = 0 and then DER'Last < N32'Last
                and then Can_Read (DER, OID_Start, OID_Len)
                and then (Val_Len = 0 or else Can_Read (DER, Pos, Val_Len))
                and then Cert_Parse_Invariant (C)
                and then NC_Invariant (DER, C),
        Post => Cert_Parse_Invariant (C)
                and then NC_Invariant (DER, C)
   is
      Ext_End : N32;
   begin
      if not Valid then return; end if;

      --  RFC 5280 §4.2: extnValue MUST NOT be empty. Handle empty extension
      --  values before slicing so every sub-parser receives a guaranteed
      --  non-empty bounded sub-slice DER (Pos .. Pos + Val_Len - 1).
      if Val_Len = 0 then
         Handle_Empty_Extension (DER, OID_Start, OID_Len, Is_Critical, C);
         return;
      end if;

      declare
         Val_End : constant N32 := Pos + Val_Len;
         Ext     : Byte_Seq renames DER (Pos .. Val_End - 1);
      begin
         --  Dispatch core extensions on the narrowed sub-slice Ext so no
         --  extension sub-parser can read outside its OCTET STRING value.
         if OID_Match (DER, OID_Start, OID_Len, OID_SAN) then
            Parse_Ext_SAN
              (DER                       => Ext,
               Is_Critical               => Is_Critical,
               Has_Subject               => C.Has_Subject,
               SAN_Noncrit_Empty_Subj    => C.SAN_Noncrit_Empty_Subj,
               SAN_Critical_With_Subject => C.SAN_Critical_With_Subject,
               Bad_SAN                   => C.Bad_SAN,
               SAN_Ext_Value             => C.SAN_Ext_Value,
               SAN_Num                   => C.SAN_Num,
               SANs                      => C.SANs,
               IP_SAN_Num                => C.IP_SAN_Num,
               IP_SANs                   => C.IP_SANs,
               SAN_Has_Email             => C.SAN_Has_Email,
               SAN_Has_Other_Name        => C.SAN_Has_Other_Name,
               Bad_DER                   => C.Bad_DER,
               Consumed_End              => Ext_End,
               Valid                     => Valid);
            Check_Ext_End (Valid, Ext_End, Val_End, C.Bad_Ext_Content);

         elsif OID_Match (DER, OID_Start, OID_Len, OID_BASIC) then
            Parse_Ext_Basic_Constraints
              (DER              => Ext,
               Is_Critical      => Is_Critical,
               Ext_Basic_Crit   => C.Ext_Basic_Crit,
               Ext_Is_CA        => C.Ext_Is_CA,
               Ext_Has_Path_Len => C.Ext_Has_Path_Len,
               Ext_Path_Len     => C.Ext_Path_Len,
               Bad_Ext_Content  => C.Bad_Ext_Content,
               Bad_DER          => C.Bad_DER,
               Consumed_End     => Ext_End,
               Valid            => Valid);
            Check_Ext_End (Valid, Ext_End, Val_End, C.Bad_Ext_Content);

         elsif OID_Match (DER, OID_Start, OID_Len, OID_KEY_USAGE) then
            Parse_Ext_Key_Usage
              (DER                => Ext,
               Is_Critical        => Is_Critical,
               Ext_Key_Usage_Crit => C.Ext_Key_Usage_Crit,
               Ext_Has_Key_Usage  => C.Ext_Has_Key_Usage,
               Ext_Key_Usage      => C.Ext_Key_Usage,
               Empty_Key_Usage    => C.Empty_Key_Usage,
               Bad_DER            => C.Bad_DER,
               Consumed_End       => Ext_End,
               Valid              => Valid);
            Check_Ext_End (Valid, Ext_End, Val_End, C.Bad_Ext_Content);

         elsif OID_Match (DER, OID_Start, OID_Len, OID_SKID) then
            Parse_Ext_SKID
              (DER                 => Ext,
               Is_Critical         => Is_Critical,
               S_Subject_Key_ID    => C.S_Subject_Key_ID,
               Bad_Ext_Criticality => C.Bad_Ext_Criticality,
               Bad_Ext_Content     => C.Bad_Ext_Content,
               Bad_DER             => C.Bad_DER,
               Consumed_End        => Ext_End,
               Valid               => Valid);
            Check_Ext_End (Valid, Ext_End, Val_End, C.Bad_Ext_Content);

         elsif OID_Match (DER, OID_Start, OID_Len, OID_AKID) then
            Parse_Ext_AKID
              (DER                 => Ext,
               Is_Critical         => Is_Critical,
               S_Auth_Key_ID       => C.S_Auth_Key_ID,
               S_AKID_Serial       => C.S_AKID_Serial,
               AKID_Missing_Key_ID => C.AKID_Missing_Key_ID,
               AKID_Has_Issuer     => C.AKID_Has_Issuer,
               Bad_AKID            => C.Bad_AKID,
               Bad_Ext_Criticality => C.Bad_Ext_Criticality,
               Bad_Ext_Content     => C.Bad_Ext_Content,
               Bad_DER             => C.Bad_DER,
               Consumed_End        => Ext_End,
               Valid               => Valid);
            Check_Ext_End (Valid, Ext_End, Val_End, C.Bad_Ext_Content);

         elsif OID_Match (DER, OID_Start, OID_Len, OID_NAME_CONS) then
            Parse_Ext_Name_Constraints (Ext, Is_Critical, C);
            if not C.Bad_Ext_Content and then not C.Bad_DER then
               if not Valid_General_Subtrees (DER, C.S_Permitted_Subtrees)
                 or else not Valid_General_Subtrees (DER, C.S_Excluded_Subtrees)
               then
                  C.Bad_Ext_Content := True;
                  C.Bad_DER := True;
               end if;
            end if;

         elsif OID_Match (DER, OID_Start, OID_Len, OID_EKU) then
            Parse_Ext_EKU
              (DER                      => Ext,
               Is_Critical              => Is_Critical,
               Ext_Has_EKU              => C.Ext_Has_EKU,
               EKU_Is_Critical          => C.EKU_Is_Critical,
               EKU_Has_Server_Auth      => C.EKU_Has_Server_Auth,
               EKU_Has_Client_Auth      => C.EKU_Has_Client_Auth,
               EKU_Has_OCSP_Signing     => C.EKU_Has_OCSP_Signing,
               EKU_Has_Code_Signing     => C.EKU_Has_Code_Signing,
               EKU_Has_Email_Protection => C.EKU_Has_Email_Protection,
               EKU_Has_Time_Stamping    => C.EKU_Has_Time_Stamping,
               EKU_Has_Precert_Signing  => C.EKU_Has_Precert_Signing,
               EKU_Has_Any              => C.EKU_Has_Any,
               Bad_EKU_Content          => C.Bad_EKU_Content,
               Bad_DER                  => C.Bad_DER,
               Consumed_End             => Ext_End,
               Valid                    => Valid);
            Check_Ext_End (Valid, Ext_End, Val_End, C.Bad_Ext_Content);

         elsif OID_Match (DER, OID_Start, OID_Len, OID_CRL_DP) then
            Parse_Ext_CRL_DP
              (DER          => Ext,
               Is_Critical  => Is_Critical,
               S_CRL_DP     => C.S_CRL_DP,
               Bad_CRL_DP   => C.Bad_CRL_DP,
               Bad_DER      => C.Bad_DER,
               Consumed_End => Ext_End,
               Valid        => Valid);
            Check_Ext_End (Valid, Ext_End, Val_End, C.Bad_Ext_Content);

         else
            Dispatch_Policy_And_Info_Extension
              (DER                   => DER,
               OID_Start             => OID_Start,
               OID_Len               => OID_Len,
               Ext                   => Ext,
               Is_Critical           => Is_Critical,
               Unhandled_Crit_Policy => C.Unhandled_Crit_Policy,
               Ext_Unknown_Critical  => C.Ext_Unknown_Critical,
               Bad_Ext_Criticality   => C.Bad_Ext_Criticality,
               Bad_Ext_Content       => C.Bad_Ext_Content,
               Bad_Inhibit_Value     => C.Bad_Inhibit_Value,
               Bad_Cert_Policy       => C.Bad_Cert_Policy,
               Bad_DER               => C.Bad_DER,
               Requires_Staple       => C.Requires_Staple,
               Ext_OCSP_NoCheck      => C.Ext_OCSP_NoCheck,
               Valid                 => Valid);
         end if;
      end;
   end Dispatch_Extension;

   --  Parse [3] EXPLICIT SEQUENCE of extensions (dispatcher)
   procedure Parse_Extensions
     (DER   : in     Byte_Seq;
      Pos   : in out N32;
      C     : in out Certificate;
      Valid : in out Boolean)
   with Pre  => DER'First = 0 and then DER'Last < N32'Last
                and then Cert_Parse_Invariant (C)
                and then NC_Invariant (DER, C),
        Post => Cert_Parse_Invariant (C)
                and then NC_Invariant (DER, C)
   is
      Ext_Tag_Len  : N32;
      Ext_Found    : Boolean;
      Exts_Seq_Len : N32;
      Exts_End     : N32;
      Ext_Seq_Len  : N32;
      Ext_Seq_End  : N32;
      OID_Len      : N32;
      OID_Start    : N32;
      Val_Len      : N32;
      --  Duplicate extension tracking: store OID start+len for each
      --  extension seen, reject if any OID appears twice or cap exceeded.
      Max_Seen_Exts : constant := 64;
      type Ext_OID_Entry is record
         Start : N32 := 0;
         Len   : N32 := 0;
      end record;
      type Ext_OID_Array is array (1 .. Max_Seen_Exts) of Ext_OID_Entry;
      Seen_Exts    : Ext_OID_Array := (others => (0, 0));
      Seen_Count   : Natural range 0 .. Max_Seen_Exts := 0;
      Ext_Tag_End  : N32;
   begin
      if not Valid then return; end if;
      if not (Pos <= DER'Last and then C.S_TBS.Present
              and then Pos <= C.S_TBS.Last)
      then
         return;
      end if;

      Parse_Explicit_Tag (DER, Pos, TAG_EXTENSIONS, Ext_Tag_Len,
                           Ext_Found, Valid);
      if not (Valid and then Ext_Found) then return; end if;
      if not Can_Read (DER, Pos, Ext_Tag_Len) then
         Valid := False; return;
      end if;
      Ext_Tag_End := Pos + Ext_Tag_Len;

      C.Has_Extensions := True;
      --  Outer SEQUENCE of extensions (RFC 5280: SIZE (1..MAX))
      if Pos >= Ext_Tag_End or else Pos > DER'Last then
         C.Bad_DER := True;
         Pos := Ext_Tag_End;
         return;
      end if;
      Parse_Sequence (DER, Pos, Exts_Seq_Len, Valid);
      if not Valid then return; end if;

      if Can_Read (DER, Pos, Exts_Seq_Len) then
         Exts_End := Pos + Exts_Seq_Len;
      else
         Valid := False;
         return;
      end if;
      if Exts_Seq_Len = 0 or else Exts_End /= Ext_Tag_End then
         C.Bad_DER := True;
      end if;

      --  Loop through each Extension SEQUENCE
      while Valid and then Pos < Exts_End
            and then Pos <= DER'Last
      loop
         pragma Loop_Invariant (Cert_Parse_Invariant (C));
         pragma Loop_Invariant (NC_Invariant (DER, C));
         if DER (Pos) /= TAG_SEQUENCE then
            C.Bad_DER := True;
            Pos := Exts_End;
            exit;
         end if;
         Parse_Sequence (DER, Pos, Ext_Seq_Len, Valid);
         if not Valid then exit; end if;
         if not Can_Read (DER, Pos, Ext_Seq_Len)
           or else Pos + Ext_Seq_Len > Exts_End
         then
            Valid := False; exit;
         end if;
         Ext_Seq_End := Pos + Ext_Seq_Len;

         --  OID
         if Pos >= Ext_Seq_End or else Pos > DER'Last
           or else DER (Pos) /= TAG_OID
         then
            C.Bad_DER := True;
            Pos := Ext_Seq_End;
         else
            Pos := Pos + 1;
            if Pos > DER'Last then Valid := False; exit; end if;
            Parse_Length (DER, Pos, OID_Len, Valid);
            if not Valid then exit; end if;
            if OID_Len = 0 or else not Can_Read (DER, Pos, OID_Len)
              or else Pos + OID_Len > Ext_Seq_End
            then
               C.Bad_DER := True;
               Pos := Ext_Seq_End;
            else
               OID_Start := Pos;
               if not Is_Canonical_DER_OID (DER, OID_Start, OID_Len) then
                  C.Bad_DER := True;
               end if;
               Pos := Pos + OID_Len;

               --  Check for duplicate extension OID
               declare
                  Is_Dup : Boolean := False;
               begin
                  for J in 1 .. Seen_Count loop
                     pragma Loop_Invariant (Seen_Count <= Max_Seen_Exts);
                     if Seen_Exts (J).Len = OID_Len
                        and then Can_Read (DER, Seen_Exts (J).Start,
                                           Seen_Exts (J).Len)
                        and then OID_Len - 1 <= DER'Last - OID_Start
                        and then OID_Len - 1 <=
                          DER'Last - Seen_Exts (J).Start
                     then
                        declare
                           Match : Boolean := True;
                        begin
                           for K in N32 range 0 .. OID_Len - 1 loop
                              pragma Loop_Invariant (K <= OID_Len - 1);
                              if DER (OID_Start + K) /=
                                 DER (Seen_Exts (J).Start + K)
                              then
                                 Match := False;
                                 exit;
                              end if;
                           end loop;
                           if Match then
                              Is_Dup := True;
                           end if;
                        end;
                     end if;
                  end loop;
                  if Is_Dup then
                     C.Ext_Duplicate := True;
                  end if;
               end;
               pragma Assert (Cert_Parse_Invariant (C) and then NC_Invariant (DER, C));
               if Seen_Count < Max_Seen_Exts then
                  Seen_Count := Seen_Count + 1;
                  Seen_Exts (Seen_Count) :=
                    (Start => OID_Start, Len => OID_Len);
               else
                  --  Fail closed: cannot guarantee absence of duplicate OIDs
                  C.Ext_Duplicate := True;
                  C.Bad_DER := True;
               end if;

               --  Optional critical BOOLEAN (X.690 11.1: length 1, 0x00 or 0xFF)
               declare
                  Is_Critical : Boolean := False;
               begin
               if Pos < Ext_Seq_End and then Pos <= DER'Last
                  and then DER (Pos) = TAG_BOOLEAN
               then
                  if Can_Read (DER, Pos, 3)
                    and then Pos + 3 <= Ext_Seq_End
                    and then DER (Pos + 1) = 1
                  then
                     --  X.690 §11.5: critical is BOOLEAN DEFAULT FALSE, so
                     --  explicit FALSE (0x00) MUST be omitted in DER; only
                     --  0xFF (TRUE) may appear.
                     if DER (Pos + 2) /= 16#FF# then
                        C.Bad_DER := True;
                     end if;
                     Is_Critical := DER (Pos + 2) /= 0;
                     Pos := Pos + 3;
                  else
                     C.Bad_DER := True;
                     Skip_TLV (DER, Pos, Valid);
                     if not Valid then exit; end if;
                  end if;
               end if;

               --  OCTET STRING wrapping the extension value
               if Pos < Ext_Seq_End and then Pos <= DER'Last
                  and then DER (Pos) = TAG_OCTETSTRING
               then
                  Pos := Pos + 1;
                  if Pos > DER'Last then Valid := False; exit; end if;
                  Parse_Length (DER, Pos, Val_Len, Valid);
                  if not Valid then exit; end if;
                  if not Can_Read (DER, Pos, Val_Len) then
                     Valid := False; exit;
                  end if;

                  declare
                     Val_Start : constant N32 := Pos;
                     Val_End   : constant N32 := Pos + Val_Len;
                  begin
                  --  Extension SEQUENCE must end right after extnValue
                  if Val_End /= Ext_Seq_End then
                     C.Bad_DER := True;
                  end if;

               --  RFC 5280: extension value must not be empty
               if Val_Len = 0 then
                  C.Bad_Ext_Content := True;
               end if;

               --  Dispatch based on the OID
               Dispatch_Extension
                 (DER, OID_Start, OID_Len, Pos, Val_Len, Is_Critical, C, Valid);
               pragma Unreferenced (Val_Start);
               end;  --  Val_Start/Val_End declare block
            else
               --  Missing extnValue OCTET STRING
               C.Bad_DER := True;
            end if;

            end;  --  Is_Critical declare block
            Pos := Ext_Seq_End;
            end if;
         end if;
      end loop;
      pragma Assert_And_Cut
        (Cert_Parse_Invariant (C) and then NC_Invariant (DER, C));
      if Valid and then Pos /= Ext_Tag_End then
         Pos := Ext_Tag_End;
      end if;
   end Parse_Extensions;

   --  7. Parse outer signature algorithm SEQUENCE + signature BIT STRING
   procedure Parse_Outer_Sig_And_Value
     (DER     : in     Byte_Seq;
      Pos     : in out N32;
      TBS_Alg : in     Span;
      C       : in out Certificate;
      Valid   : in out Boolean)
   with Pre  => DER'First = 0 and then DER'Last < N32'Last
                and then Span_In_Range (TBS_Alg, DER'Last)
                and then Cert_Parse_Invariant (C)
                and then NC_Invariant (DER, C),
        Post => Cert_Parse_Invariant (C)
                and then NC_Invariant (DER, C)
                and then (if Valid then
                            C.Sig_Algo_2 = Algo_Unknown
                            or else Is_Valid_Sig_Algorithm (C.Sig_Algo_2))
   is
   begin
      if not Valid then return; end if;

      --  Signature Algorithm (RFC 5280 4.1.1.2: MUST match TBS AlgorithmIdentifier
      --  byte-for-byte, including parameters)
      if Pos <= DER'Last then
         declare
            SA2_Len  : N32;
            SA2_End  : N32;
            SA2_Span : Span := (0, 0, False);
            SA2_Algo : Algorithm_ID;
         begin
            Parse_Sequence (DER, Pos, SA2_Len, Valid);
            if Valid and then (SA2_Len = 0 or else not Can_Read (DER, Pos, SA2_Len)) then
               Valid := False;
            end if;
            if Valid then
               SA2_End := Pos + SA2_Len;
               SA2_Span := (First => Pos, Last => SA2_End - 1, Present => True);
               if not Spans_Equal (DER, TBS_Alg, SA2_Span) then
                  C.Bad_DER := True;
               end if;
               if Pos <= DER'Last then
                  Parse_Sig_Algorithm_OID (DER, Pos, SA2_Algo, Valid);
                  if not Valid or else Pos > SA2_End then
                     Valid := False; return;
                  end if;
                  Validate_Cert_Sig_Alg_Params (DER, Pos, SA2_End, SA2_Algo, C.Bad_DER);
                  C.Sig_Algo_2 := SA2_Algo;
               end if;
               Pos := SA2_End;  --  skip past entire algo sequence
            end if;
         end;
      end if;

      --  Signature Value (BIT STRING)
      if Valid then
         if Pos > DER'Last or else DER (Pos) /= TAG_BITSTRING then
            Valid := False;
            return;
         end if;
         declare
            Sig_Len     : N32;
            Sig_Unused  : Byte;
         begin
            Pos := Pos + 1;
            if Pos > DER'Last then
               Valid := False;
               return;
            end if;
            Parse_Length (DER, Pos, Sig_Len, Valid);
            if not Valid or else Sig_Len < 2 or else Pos > DER'Last
              or else not Can_Read (DER, Pos, Sig_Len)
            then
               Valid := False;
               return;
            end if;
            Sig_Unused := DER (Pos);
            --  RFC 5280 4.1.1.3: the signature BIT STRING has no
            --  unused bits. Anything else is a malleable encoding
            --  (the same bytes could carry two "signatures").
            if Sig_Unused /= 0 then
               C.Bad_DER := True;
            end if;
            Pos := Pos + 1;
            Sig_Len := Sig_Len - 1;
            if Sig_Len > Max_Sig_Bytes then
               C.Bad_DER := True;
            end if;
            if (C.Sig_Algo = Algo_ML_DSA_44 and then Sig_Len /= 2420)
               or else (C.Sig_Algo = Algo_ML_DSA_65 and then Sig_Len /= 3309)
               or else (C.Sig_Algo = Algo_ML_DSA_87 and then Sig_Len /= 4627)
            then
               C.Bad_DER := True;
            end if;
            Copy_Bytes (DER, Pos, Sig_Len, C.Sig_Buf, C.Sig_Buf_Len);
            Pos := Pos + Sig_Len;
            --  Reject trailing bytes after signatureValue inside the outer
            --  Certificate SEQUENCE / input buffer (prevents DER malleability).
            if Pos /= DER'Last + 1 then
               Valid := False;
            end if;
         end;
      end if;
   end Parse_Outer_Sig_And_Value;

   ----------------------------------------------------------------------------
   --  Main certificate parser (thin orchestrator)
   ----------------------------------------------------------------------------


   procedure Parse_Certificate
     (DER  : in     Byte_Seq;
      Cert :    out Certificate;
      OK   :    out Boolean)
   is
      Pos       : N32 := 0;
      TBS_Start : N32;
      TBS_Len   : N32;
      TBS_Alg   : Span := (0, 0, False);
      Valid     : Boolean := True;

      --  Fields we'll populate
      C : Certificate;
   begin
      --  Initialize
      C := Certificate'(Valid_Flag          => False,
                         Cert_Version        => 0,
                         S_Issuer_CN         => (0, 0, False),
                         S_Issuer_Org        => (0, 0, False),
                         S_Issuer_Country    => (0, 0, False),
                         S_Subject_CN        => (0, 0, False),
                         S_Subject_Org       => (0, 0, False),
                         S_Subject_Country   => (0, 0, False),
                         S_Issuer_Raw        => (0, 0, False),
                         S_Subject_Raw       => (0, 0, False),
                         S_Permitted_Subtrees => (0, 0, False),
                         S_Excluded_Subtrees  => (0, 0, False),
                         S_Serial            => (0, 0, False),
                         S_TBS               => (0, 0, False),
                         Validity_Not_Before => (others => 0),
                         Validity_Not_After  => (others => 0),
                         PK_Algo             => Algo_Unknown,
                         PK_Buf              => (others => 0),
                         PK_Buf_Len          => 0,
                         PK_RSA_Exp          => 0,
                         Sig_Algo            => Algo_Unknown,
                         Sig_Buf             => (others => 0),
                         Sig_Buf_Len         => 0,
                         Ext_Is_CA           => False,
                         Ext_Has_Path_Len    => False,
                         Ext_Path_Len        => 0,
                         Ext_Key_Usage       => 0,
                         Ext_Has_Key_Usage   => False,
                         Ext_Key_Usage_Crit   => False,
                         Ext_Basic_Crit       => False,
                         Ext_Unknown_Critical => False,
                         Unhandled_Crit_Policy => False,
                         Ext_Duplicate        => False,
                         Has_Extensions       => False,
                         Sig_Algo_2           => Algo_Unknown,
                         S_Auth_Key_ID       => (0, 0, False),
                         S_AKID_Serial       => (0, 0, False),
                         S_Subject_Key_ID    => (0, 0, False),
                         SANs                => (others => (0, 0, False)),
                         SAN_Num             => 0,
                         SAN_Ext_Value       => (0, 0, False),
                         SAN_Has_Email       => False,
                         SAN_Has_Other_Name  => False,
                         IP_SANs             => (others => (0, 0, False)),
                         IP_SAN_Num          => 0,
                         Bad_Ext_Criticality => False,
                         Bad_Serial          => False,
                         Bad_Time_Format     => False,
                         Bad_SAN             => False,
                         Empty_Key_Usage     => False,
                         Has_Subject         => False,
                         Has_Unique_ID       => False,
                         SAN_Noncrit_Empty_Subj => False,
                         Bad_Ext_Content     => False,
                         Bad_PubKey          => False,
                         AKID_Missing_Key_ID => False,
                         AKID_Has_Issuer     => False,
                         Has_Name_Constraints => False,
                         NC_Noncritical      => False,
                         Bad_Inhibit_Value   => False,
                         Bad_DER             => False,
                         Bad_Cert_Policy     => False,
                         Bad_AKID            => False,
                         Bad_Subject_Encoding => False,
                         Bad_EKU_Content     => False,
                         Ext_Has_EKU         => False,
                         EKU_Has_Any         => False,
                         EKU_Has_Server_Auth => False,
                         EKU_Has_Client_Auth => False,
                         EKU_Has_OCSP_Signing => False,
                         EKU_Has_Code_Signing => False,
                         EKU_Has_Email_Protection => False,
                         EKU_Has_Time_Stamping => False,
                         EKU_Has_Precert_Signing => False,
                         EKU_Is_Critical     => False,
                         Bad_CRL_DP          => False,
                         SAN_Critical_With_Subject => False,
                         V3_UniqueID_NoExts  => False,
                         Requires_Staple     => False,
                         Ext_OCSP_NoCheck    => False,
                         S_SPKI_Bits         => (0, 0, False),
                         S_CRL_DP            => (0, 0, False));

      --  Outer SEQUENCE (Certificate)
      if Pos > DER'Last then Cert := C; OK := False; return; end if;
      declare
         Outer_Len : N32;
         Outer_End : N32;
      begin
         Parse_Sequence (DER, Pos, Outer_Len, Valid);
         if not Valid then Cert := C; OK := False; return; end if;
         if not Can_Read (DER, Pos, Outer_Len) then
            Cert := C; OK := False; return;
         end if;
         Outer_End := Pos + Outer_Len;
         --  Reject trailing data: outer SEQUENCE must consume entire DER
         if Outer_End /= DER'Last + 1 then
            Cert := C; OK := False; return;
         end if;
      end;

      --  TBS Certificate SEQUENCE
      TBS_Start := Pos;
      if Pos > DER'Last then Cert := C; OK := False; return; end if;
      Parse_Sequence (DER, Pos, TBS_Len, Valid);
      if not Valid then Cert := C; OK := False; return; end if;
      --  Verify TBS content fits within DER buffer (prevents N32 overflow)
      if not Can_Read (DER, Pos, TBS_Len) then
         Cert := C; OK := False; return;
      end if;
      C.S_TBS := (First => TBS_Start, Last => Pos + TBS_Len - 1, Present => True);

      --  Version + Serial
      Parse_Version_Serial (DER, Pos, C, Valid);
      if not Valid then Cert := C; OK := False; return; end if;

      --  TBS Signature Algorithm
      Parse_TBS_Sig_Algorithm (DER, Pos, C, TBS_Alg, Valid);
      if not Valid then Cert := C; OK := False; return; end if;

      --  Issuer (SEQUENCE of RDN SETs)
      if Pos > DER'Last then Cert := C; OK := False; return; end if;
      declare
         Issuer_Len : N32;
         Issuer_Enc : Boolean := False;
      begin
         Parse_Sequence (DER, Pos, Issuer_Len, Valid);
         if not Valid then Cert := C; OK := False; return; end if;
         if Issuer_Len > 0 and then not Can_Read (DER, Pos, Issuer_Len) then
            Cert := C; OK := False; return;
         end if;
         if Issuer_Len > 0 then
            C.S_Issuer_Raw := (First   => Pos,
                               Last    => Pos + Issuer_Len - 1,
                               Present => True);
            Parse_Name
              (DER             => DER (Pos .. Pos + Issuer_Len - 1),
               Encoding_Policy => Legacy_Issuer_Compat,
               CN              => C.S_Issuer_CN,
               Org             => C.S_Issuer_Org,
               Country         => C.S_Issuer_Country,
               Bad_Subject_Enc => Issuer_Enc,
               Bad_DER         => C.Bad_DER,
               OK              => Valid);
            Pos := Pos + Issuer_Len;
         else
            C.S_Issuer_Raw     := (0, 0, False);
            C.S_Issuer_CN      := (0, 0, False);
            C.S_Issuer_Org     := (0, 0, False);
            C.S_Issuer_Country := (0, 0, False);
         end if;
      end;

      --  Validity
      Parse_Validity (DER, Pos, C, Valid);
      if not Valid then Cert := C; OK := False; return; end if;

      --  Subject (SEQUENCE of RDN SETs)
      if Pos > DER'Last then Cert := C; OK := False; return; end if;
      declare
         Subject_Len : N32;
      begin
         Parse_Sequence (DER, Pos, Subject_Len, Valid);
         if not Valid then Cert := C; OK := False; return; end if;
         if Subject_Len > 0 and then not Can_Read (DER, Pos, Subject_Len) then
            Cert := C; OK := False; return;
         end if;
         C.Has_Subject := (Subject_Len > 0);
         if Subject_Len > 0 then
            pragma Assert (Pos <= Pos + Subject_Len - 1);
            C.S_Subject_Raw := (First   => Pos,
                                Last    => Pos + Subject_Len - 1,
                                Present => True);
            Parse_Name
              (DER             => DER (Pos .. Pos + Subject_Len - 1),
               Encoding_Policy => Record_Subject_Flag,
               CN              => C.S_Subject_CN,
               Org             => C.S_Subject_Org,
               Country         => C.S_Subject_Country,
               Bad_Subject_Enc => C.Bad_Subject_Encoding,
               Bad_DER         => C.Bad_DER,
               OK              => Valid);
            Pos := Pos + Subject_Len;
         else
            C.S_Subject_Raw     := (0, 0, False);
            C.S_Subject_CN      := (0, 0, False);
            C.S_Subject_Org     := (0, 0, False);
            C.S_Subject_Country := (0, 0, False);
         end if;
      end;

      --  SubjectPublicKeyInfo
      Parse_SPKI (DER, Pos, C, Valid);
      if not Valid then Cert := C; OK := False; return; end if;

      --  Optional Unique IDs
      Parse_Unique_IDs (DER, Pos, C, Valid);

      --  Extensions
      Parse_Extensions (DER, Pos, C, Valid);

      --  RFC 5280 §4.1.2.1: v3 with UniqueID but no extensions
      if C.Cert_Version = 3
         and then C.Has_Unique_ID
         and then not C.Has_Extensions
      then
         C.V3_UniqueID_NoExts := True;
      end if;

      --  Reject trailing unparsed bytes inside TBSCertificate
      if Valid and then C.S_TBS.Present and then Pos /= C.S_TBS.Last + 1 then
         C.Bad_DER := True;
         Pos := C.S_TBS.Last + 1;
      end if;

      --  Outer Signature Algorithm + Signature Value
      pragma Warnings (Off, """Pos"" is set by ""Parse_Outer_Sig_And_Value"" but not used");
      Parse_Outer_Sig_And_Value (DER, Pos, TBS_Alg, C, Valid);
      pragma Warnings (On, """Pos"" is set by ""Parse_Outer_Sig_And_Value"" but not used");

      C.Valid_Flag := Valid;
      --  Final safety check: verify all spans and bounded counts are valid.
      if Valid and then
        (not Spans_Valid (C, DER'Last)
         or else C.SAN_Num > Max_SANs
         or else C.IP_SAN_Num > Max_SANs
         or else C.PK_Buf_Len > Max_PK_Bytes
         or else C.Sig_Buf_Len > Max_Sig_Bytes
         or else not Is_Valid_Date_Time (C.Validity_Not_Before)
         or else not Is_Valid_Date_Time (C.Validity_Not_After)
         or else not Algo_Domain_Valid (C))
      then
         C.Valid_Flag := False;
         Valid := False;
      end if;
      --  Note: Algorithms_Valid is NOT checked here — certs with
      --  unknown algorithms still parse successfully. The caller
      --  checks algorithms via Is_Structurally_Valid.
      if Valid then
         Lemma_Name_Constraints_Vetted (DER, C);
      end if;
      Cert := C;
      OK := Valid;
   end Parse_Certificate;

end X509.Parser;

with X509.DER; use X509.DER;

package body X509.Names with
   SPARK_Mode => On
is

   function Matches_Hostname
     (Cert     : Certificate;
      DER      : Byte_Seq;
      Hostname : String) return Boolean
   is
      --  Check if DER span matches Hostname exactly (case-insensitive)
      function Exact_Match (S : Span) return Boolean
      with Pre  => DER'First = 0 and DER'Last < N32'Last,
           Post => (if Exact_Match'Result then Hostname'Length > 0)
      is
         Len : N32;
      begin
         if not S.Present or else S.Last < S.First then
            return False;
         end if;
         Len := S.Last - S.First + 1;
         if Hostname'Length = 0 or else Len /= N32 (Hostname'Length) then
            return False;
         end if;
         if not Can_Read (DER, S.First, Len) then
            return False;
         end if;
         --  Now: S.First + Len - 1 <= DER'Last
         --  and  Len = N32(Hostname'Length), so Natural(Len) - 1 < Hostname'Length
         if Len > N32 (Natural'Last) then return False; end if;
         --  Len > 0 and Len = Hostname'Length, so Hostname is non-empty
         pragma Assert (Hostname'Length > 0);
         pragma Assert (Hostname'First <= Hostname'Last);
         declare
            H_Idx : Natural := Hostname'First;
         begin
            for I in N32 range 0 .. Len - 1 loop
               pragma Loop_Invariant (S.First + Len - 1 <= DER'Last);
               pragma Loop_Invariant
                 (H_Idx in Hostname'First .. Hostname'Last);
               pragma Loop_Invariant (I <= Len - 1);
               if To_Lower (DER (S.First + I)) /=
                  Char_To_Lower (Hostname (H_Idx))
               then
                  return False;
               end if;
               if H_Idx < Hostname'Last then
                  H_Idx := H_Idx + 1;
               end if;
            end loop;
         end;
         return True;
      end Exact_Match;

      --  Check if DER span matches Hostname with wildcard support.
      --  A leading "*." in the DER span matches exactly one label in
      --  Hostname (e.g. *.example.com matches foo.example.com but
      --  not foo.bar.example.com).
      function Span_Matches (S : Span) return Boolean
      with Pre  => DER'First = 0 and DER'Last < N32'Last,
           Post =>
             (if Span_Matches'Result then
                Hostname'Length > 0
                and then S.Present
                and then S.Last >= S.First
                and then
                  (if S.Last - S.First + 1 >= 3
                     and then Can_Read (DER, S.First, S.Last - S.First + 1)
                     and then DER (S.First) = 16#2A#
                     and then DER (S.First + 1) = 16#2E#
                   then
                     S.Last - S.First >= 4
                     and then DER (S.First + 2) /= 16#2E#
                     and then DER (S.Last) /= 16#2E#
                     and then (for some K in S.First + 3 .. S.Last - 1 =>
                                 DER (K) = 16#2E#)
                     and then (for all K in S.First + 2 .. S.Last =>
                                 DER (K) /= 16#2A#)))
      is
         Len : N32;
      begin
         if not S.Present or else S.Last < S.First then
            return False;
         end if;
         Len := S.Last - S.First + 1;
         if not Can_Read (DER, S.First, Len) then
            return False;
         end if;

         --  Check for wildcard pattern "*."
         if Len >= 3 and then DER (S.First) = 16#2A#    --  '*'
            and then DER (S.First + 1) = 16#2E#          --  '.'
         then
            --  RFC 6125 §6.4.3 / CABF BR: a wildcard must cover at least two
            --  non-empty labels after "*." (e.g. "*.example.com", never
            --  "*.com", "*..com", or "*.com."), and must not contain another
            --  wildcard '*' or empty label ".." in the suffix.
            if Len < 5 then
               return False;
            end if;
            declare
               Wild_Rest_First  : constant N32 := S.First + 2;
               Wild_Rest_Len    : constant N32 := Len - 2;
               Has_Interior_Dot : Boolean := False;
            begin
               if DER (Wild_Rest_First) = 16#2E#
                  or else DER (S.Last) = 16#2E#
               then
                  return False;
               end if;
               for K in Wild_Rest_First .. S.Last loop
                  pragma Loop_Invariant
                    (Has_Interior_Dot =
                       (for some M in Wild_Rest_First + 1 .. K - 1 =>
                          M < S.Last and then DER (M) = 16#2E#));
                  pragma Loop_Invariant
                    (for all M in Wild_Rest_First .. K - 1 =>
                       DER (M) /= 16#2A#);
                  if DER (K) = 16#2A# then
                     return False;
                  end if;
                  if DER (K) = 16#2E# then
                     if K > Wild_Rest_First and then K < S.Last then
                        if DER (K - 1) = 16#2E# then
                           return False;
                        end if;
                        Has_Interior_Dot := True;
                     end if;
                  end if;
               end loop;
               if not Has_Interior_Dot then
                  return False;
               end if;

               --  Find the first '.' in Hostname
               declare
                  Dot_Pos : Natural := 0;
               begin
                  for J in Hostname'Range loop
                     if Hostname (J) = '.' then
                        Dot_Pos := J;
                        exit;
                     elsif Hostname (J) = '*' then
                        return False;
                     end if;
                  end loop;

                  --  Must have a dot, and it must not be the first or last char
                  if Dot_Pos = 0
                     or else Dot_Pos = Hostname'First
                     or else Dot_Pos = Hostname'Last
                  then
                     return False;
                  end if;

                  --  The part after the dot in Hostname must match
                  --  the part after "*." in the DER span
                  declare
                     Host_Rest_First : constant Natural := Dot_Pos + 1;
                     Host_Rest_Len   : constant Natural :=
                        Hostname'Last - Host_Rest_First + 1;
                  begin
                     if N32 (Host_Rest_Len) /= Wild_Rest_Len then
                        return False;
                     end if;
                     if not Can_Read (DER, Wild_Rest_First, Wild_Rest_Len) then
                        return False;
                     end if;
                     pragma Assert (Host_Rest_First <= Hostname'Last);
                     declare
                        H_Idx : Natural := Host_Rest_First;
                     begin
                        for I in N32 range 0 .. Wild_Rest_Len - 1 loop
                           pragma Loop_Invariant
                             (Wild_Rest_First + Wild_Rest_Len - 1 <= DER'Last);
                           pragma Loop_Invariant
                             (H_Idx in Host_Rest_First .. Hostname'Last);
                           pragma Loop_Invariant (I <= Wild_Rest_Len - 1);
                           if To_Lower (DER (Wild_Rest_First + I)) /=
                              Char_To_Lower (Hostname (H_Idx))
                           then
                              return False;
                           end if;
                           if H_Idx < Hostname'Last then
                              H_Idx := H_Idx + 1;
                           end if;
                        end loop;
                     end;
                     return True;
                  end;
               end;
            end;
         else
            --  No wildcard: exact match
            return Exact_Match (S);
         end if;
      end Span_Matches;

      --  Check if Hostname looks like an IPv4 address (digits and dots only)
      function Is_IPv4_String return Boolean
      with Post => (if Is_IPv4_String'Result then
                       Hostname'Length >= 7 and Hostname'Length <= 15)
      is
      begin
         if Hostname'Length < 7 or Hostname'Length > 15 then
            return False;
         end if;
         for I in Hostname'Range loop
            if Hostname (I) not in '0' .. '9' | '.' then
               return False;
            end if;
         end loop;
         return True;
      end Is_IPv4_String;

      --  Parse IPv4 string "a.b.c.d" to 4 bytes.
      --  Returns True on success with IP_Bytes filled.
      procedure Parse_IPv4
        (IP_Bytes : out Byte_Seq;
         OK       : out Boolean)
      with Pre => IP_Bytes'First = 0 and IP_Bytes'Last = 3
      is
         Octet : Natural := 0;
         B_Idx : N32 := 0;
         Have_Digit : Boolean := False;
      begin
         IP_Bytes := (others => 0);
         OK := False;
         pragma Assert (IP_Bytes'Last = 3);
         for I in Hostname'Range loop
            pragma Loop_Invariant (Octet <= 255);
            pragma Loop_Invariant (B_Idx <= 3);
            pragma Loop_Invariant (IP_Bytes'First = 0);
            pragma Loop_Invariant (IP_Bytes'Last = 3);
            if Hostname (I) = '.' then
               if not Have_Digit then return; end if;
               if Octet > 255 then return; end if;
               if B_Idx > 2 then return; end if;
               pragma Assert (B_Idx in IP_Bytes'Range);
               IP_Bytes (B_Idx) := Byte (Octet);
               B_Idx := B_Idx + 1;
               Octet := 0;
               Have_Digit := False;
            elsif Hostname (I) in '0' .. '9' then
               --  Reject leading zeros in decimal octets (e.g. "010.0.0.1")
               if Have_Digit and then Octet = 0 then return; end if;
               Have_Digit := True;
               Octet := Octet * 10 +
                  (Character'Pos (Hostname (I)) - Character'Pos ('0'));
               if Octet > 255 then return; end if;
            else
               return;
            end if;
         end loop;
         if not Have_Digit then return; end if;
         if Octet > 255 or B_Idx /= 3 then return; end if;
         pragma Assert (IP_Bytes'Last = 3);
         IP_Bytes (IP_Bytes'Last) := Byte (Octet);
         OK := True;
      end Parse_IPv4;

      --  Check if Hostname looks like an IPv6 address (hex digits and colons)
      function Is_IPv6_String return Boolean
      with Post => (if Is_IPv6_String'Result then
                       Hostname'Length >= 2 and Hostname'Length <= 39)
      is
      begin
         if Hostname'Length < 2 or Hostname'Length > 39 then
            return False;
         end if;
         --  Must contain at least one colon
         declare
            Has_Colon : Boolean := False;
         begin
            for I in Hostname'Range loop
               if Hostname (I) = ':' then
                  Has_Colon := True;
               elsif Hostname (I) not in '0' .. '9' | 'a' .. 'f'
                                        | 'A' .. 'F'
               then
                  return False;
               end if;
            end loop;
            return Has_Colon;
         end;
      end Is_IPv6_String;

      --  Parse IPv6 string to 16 bytes.
      --  Supports full form (1:2:3:4:5:6:7:8) and :: compression.
      --  Hostname must be 2..39 chars (checked by Is_IPv6_String).
      procedure Parse_IPv6
        (IP_Bytes : out Byte_Seq;
         OK       : out Boolean)
      with Pre => IP_Bytes'First = 0 and IP_Bytes'Length = 16
                  and Hostname'Length >= 2 and Hostname'Length <= 39
      is
         subtype Group_Idx is Natural range 0 .. 7;
         subtype Hex_Group is Natural range 0 .. 65535;

         function Hex_Val (Ch : Character) return Natural is
           (if Ch in '0' .. '9' then Character'Pos (Ch) - Character'Pos ('0')
            elsif Ch in 'a' .. 'f' then Character'Pos (Ch) - Character'Pos ('a') + 10
            elsif Ch in 'A' .. 'F' then Character'Pos (Ch) - Character'Pos ('A') + 10
            else 0)
         with Post => Hex_Val'Result <= 15;

         Groups  : array (Group_Idx) of Hex_Group := (others => 0);
         G_Count : Natural range 0 .. 8 := 0;
         DC_Idx  : Integer range -1 .. 8 := -1;
         Val     : Natural range 0 .. 65535 := 0;
         Chars   : Natural range 0 .. 4 := 0;
         I       : Positive := Hostname'First;
         Prev_Colon    : Boolean := False;
         Leading_Colon : Boolean := False;
      begin
         IP_Bytes := (others => 0);
         OK := False;

         while I <= Hostname'Last loop
            pragma Loop_Invariant (I >= Hostname'First);
            pragma Loop_Invariant (G_Count <= 8);
            pragma Loop_Invariant (Val <= 65535);
            pragma Loop_Invariant (Chars <= 4);
            pragma Loop_Invariant (DC_Idx in -1 .. 8);
            pragma Loop_Variant (Increases => I);

            if Hostname (I) = ':' then
               Leading_Colon := False;
               if Prev_Colon then
                  --  This is the second ':' of '::'
                  if DC_Idx >= 0 then return; end if;  --  duplicate ::
                  DC_Idx := G_Count;
                  Prev_Colon := False;
               else
                  --  First colon — store pending group if any
                  if Chars > 0 then
                     if G_Count > 7 then return; end if;
                     Groups (G_Count) := Val;
                     G_Count := G_Count + 1;
                     Val := 0; Chars := 0;
                  elsif I = Hostname'First then
                     --  Leading ':' MUST be immediately followed by second ':'
                     Leading_Colon := True;
                  else
                     --  Empty group (e.g. "1::2:") — invalid
                     return;
                  end if;
                  Prev_Colon := True;
               end if;
            elsif Hostname (I) in '0' .. '9' | 'a' .. 'f' | 'A' .. 'F' then
               --  Reject single leading colon (":1:2:...")
               if Leading_Colon then return; end if;
               Prev_Colon := False;
               if Chars >= 4 then return; end if;
               declare
                  H   : constant Natural := Hex_Val (Hostname (I));
                  New_Val : constant Natural := Val * 16 + H;
               begin
                  if New_Val > 65535 then return; end if;
                  Val := New_Val;
               end;
               Chars := Chars + 1;
            else
               return;
            end if;
            if I = Hostname'Last then exit; end if;
            I := I + 1;
         end loop;

         --  Reject trailing single colon (e.g. "1:2:3:4:5:6:7:8:" or "1::2:")
         if Prev_Colon then return; end if;

         --  Final group
         if Chars > 0 then
            if G_Count > 7 then return; end if;
            Groups (G_Count) := Val;
            G_Count := G_Count + 1;
         end if;

         if DC_Idx < 0 then
            if G_Count /= 8 then return; end if;
         else
            --  RFC 4291: '::' must compress at least one 16-bit group
            if G_Count > 7 then return; end if;
         end if;

         --  Expand groups into 16 bytes
         if DC_Idx < 0 then
            --  No compression: exactly 8 groups
            for J in Group_Idx loop
               pragma Loop_Invariant (J <= 7);
               IP_Bytes (N32 (J) * 2)     := Byte (Groups (J) / 256);
               IP_Bytes (N32 (J) * 2 + 1) := Byte (Groups (J) mod 256);
            end loop;
         else
            --  Left groups go at start (indices 0 .. DC_Idx-1)
            if DC_Idx > 0 then
               for J in 0 .. DC_Idx - 1 loop
                  pragma Loop_Invariant (J <= 7);
                  IP_Bytes (N32 (J) * 2)     := Byte (Groups (J) / 256);
                  IP_Bytes (N32 (J) * 2 + 1) := Byte (Groups (J) mod 256);
               end loop;
            end if;
            --  Right groups go at end
            if G_Count < DC_Idx then return; end if;
            declare
               RC   : constant Natural := G_Count - DC_Idx;
               Base : constant Natural := 8 - RC;
            begin
               if RC > 0 and then Base + RC <= 8
                  and then DC_Idx + RC <= 8
               then
                  for J in 0 .. RC - 1 loop
                     pragma Loop_Invariant (J < RC);
                     pragma Loop_Invariant (Base + J <= 7);
                     pragma Loop_Invariant (DC_Idx + J <= 7);
                     IP_Bytes (N32 (Base + J) * 2)     :=
                        Byte (Groups (DC_Idx + J) / 256);
                     IP_Bytes (N32 (Base + J) * 2 + 1) :=
                        Byte (Groups (DC_Idx + J) mod 256);
                  end loop;
               end if;
            end;
         end if;
         OK := True;
      end Parse_IPv6;

      --  Match an IP SAN span (4 bytes for IPv4) against parsed IP
      function IP_SAN_Matches (S : Span; Expected : Byte_Seq) return Boolean
      with Pre => DER'First = 0 and DER'Last < N32'Last
                  and Expected'First = 0 and Expected'Length = 4
      is
         Len : constant N32 := Span_Length (S);
      begin
         if not S.Present or Len /= 4 then
            return False;
         end if;
         if not Can_Read (DER, S.First, 4) then
            return False;
         end if;
         for I in N32 range 0 .. 3 loop
            pragma Loop_Invariant (S.First + I <= DER'Last);
            if DER (S.First + I) /= Expected (I) then
               return False;
            end if;
         end loop;
         return True;
      end IP_SAN_Matches;

      function IP6_SAN_Matches (S : Span; Expected : Byte_Seq) return Boolean
      with Pre => DER'First = 0 and DER'Last < N32'Last
                  and Expected'First = 0 and Expected'Length = 16
      is
         Len : constant N32 := Span_Length (S);
      begin
         if not S.Present or Len /= 16 then
            return False;
         end if;
         if not Can_Read (DER, S.First, 16) then
            return False;
         end if;
         for I in N32 range 0 .. 15 loop
            pragma Loop_Invariant (S.First + I <= DER'Last);
            if DER (S.First + I) /= Expected (I) then
               return False;
            end if;
         end loop;
         return True;
      end IP6_SAN_Matches;

      --  Check if a Subject CN span looks like a DNS hostname (for legacy
      --  CN fallback only when no SAN extension is present; RFC 6125 §6.4.4).
      --  Matches BoringSSL's x509v3_looks_like_dns_name: optional leading
      --  "*.", optional single trailing ".", non-empty dot-separated labels
      --  containing only ASCII letters, digits, '_', and interior '-'.
      function Looks_Like_DNS_Name (S : Span) return Boolean
      with Pre => DER'First = 0 and DER'Last < N32'Last
      is
         Len        : N32;
         Start_Idx  : N32;
         End_Idx    : N32;
         Label_Len  : N32 := 0;
         Prev_Hyphen : Boolean := False;
      begin
         if not S.Present
           or else S.Last < S.First
           or else S.Last > DER'Last
         then
            return False;
         end if;
         Len := S.Last - S.First + 1;
         Start_Idx := S.First;
         End_Idx   := S.Last;

         --  Allow a single trailing dot if there is at least one char before it
         if Len > 1 and then DER (End_Idx) = 16#2E# then
            End_Idx := End_Idx - 1;
         end if;

         --  Allow optional leading "*." wildcard prefix
         if End_Idx - Start_Idx + 1 >= 3
           and then DER (Start_Idx) = 16#2A#
           and then DER (Start_Idx + 1) = 16#2E#
         then
            Start_Idx := Start_Idx + 2;
         end if;

         if Start_Idx > End_Idx then
            return False;
         end if;

         for I in Start_Idx .. End_Idx loop
            pragma Loop_Invariant (I >= Start_Idx and I <= End_Idx);
            pragma Loop_Invariant (End_Idx <= DER'Last);
            declare
               B : constant Byte := DER (I);
            begin
               if B = 16#2E# then
                  --  Empty label or label ending in '-'
                  if Label_Len = 0 or else Prev_Hyphen then
                     return False;
                  end if;
                  Label_Len := 0;
                  Prev_Hyphen := False;
               elsif B = 16#2D# then
                  --  '-' cannot start a label
                  if Label_Len = 0 then
                     return False;
                  end if;
                  Label_Len := Label_Len + 1;
                  Prev_Hyphen := True;
               elsif B in 16#30# .. 16#39#
                 or else B in 16#41# .. 16#5A#
                 or else B in 16#61# .. 16#7A#
                 or else B = 16#5F#
               then
                  Label_Len := Label_Len + 1;
                  Prev_Hyphen := False;
               else
                  return False;
               end if;
            end;
         end loop;

         return Label_Len > 0 and then not Prev_Hyphen;
      end Looks_Like_DNS_Name;

   begin  --  Matches_Hostname
      if not Cert.Valid_Flag or else Hostname'Length = 0 then
         return False;
      end if;
      --  A requested peer hostname MUST be printable non-space ASCII and
      --  MUST never contain a wildcard '*'.
      for I in Hostname'Range loop
         pragma Loop_Invariant
           (for all J in Hostname'First .. I - 1 =>
              Hostname (J) /= '*'
              and then Hostname (J) >= '!'
              and then Hostname (J) <= '~');
         if Hostname (I) = '*'
           or else Hostname (I) < '!'
           or else Hostname (I) > '~'
         then
            return False;
         end if;
      end loop;

      --  If hostname is an IPv4 address, match against IP SANs only
      if Is_IPv4_String then
         declare
            IP4 : Byte_Seq (0 .. 3);
            Parse_OK : Boolean;
         begin
            Parse_IPv4 (IP4, Parse_OK);
            if not Parse_OK then
               return False;
            end if;
            for I in 1 .. Cert.IP_SAN_Num loop
               if I <= Max_SANs
                  and then IP_SAN_Matches (Cert.IP_SANs (I), IP4)
               then
                  return True;
               end if;
            end loop;
            --  Walk overflow IP SANs (> Max_SANs) directly from SAN_Ext_Value
            if Cert.IP_SAN_Num >= Max_SANs
               and then Cert.SAN_Ext_Value.Present
               and then Cert.SAN_Ext_Value.First <= Cert.SAN_Ext_Value.Last
               and then Can_Read (DER, Cert.SAN_Ext_Value.First,
                                  Cert.SAN_Ext_Value.Last -
                                    Cert.SAN_Ext_Value.First + 1)
            then
               declare
                  P : N32 := Cert.SAN_Ext_Value.First;
                  E : constant N32 := Cert.SAN_Ext_Value.Last;
               begin
                  while P <= E and then P <= DER'Last loop
                     pragma Loop_Variant (Increases => P);
                     pragma Loop_Invariant (P <= DER'Last);
                     pragma Loop_Invariant (DER'Last < N32'Last);
                     declare
                        Tag     : constant Byte := DER (P);
                        GN_Len  : N32;
                        Len_OK  : Boolean := True;
                        Saved_P : constant N32 := P with Ghost;
                     begin
                        P := P + 1;
                        if P > DER'Last then exit; end if;
                        Parse_Length (DER, P, GN_Len, Len_OK);
                        if not Len_OK then exit; end if;
                        if not Can_Read (DER, P, GN_Len) then exit; end if;
                        pragma Assert (P > Saved_P);
                        if Tag = GN_IP_ADDRESS and then GN_Len = 4 then
                           if IP_SAN_Matches
                                ((First => P, Last => P + 3, Present => True),
                                 IP4)
                           then
                              return True;
                           end if;
                        end if;
                        P := P + GN_Len;
                     end;
                  end loop;
               end;
            end if;
            return False;
         end;
      end if;

      --  If hostname is an IPv6 address, match against IP SANs only
      if Is_IPv6_String then
         pragma Assert (Hostname'Length >= 2 and Hostname'Length <= 39);
         declare
            IP6 : Byte_Seq (0 .. 15);
            Parse_OK : Boolean;
         begin
            Parse_IPv6 (IP6, Parse_OK);
            if not Parse_OK then
               return False;
            end if;
            for I in 1 .. Cert.IP_SAN_Num loop
               if I <= Max_SANs
                  and then IP6_SAN_Matches (Cert.IP_SANs (I), IP6)
               then
                  return True;
               end if;
            end loop;
            if Cert.IP_SAN_Num >= Max_SANs
               and then Cert.SAN_Ext_Value.Present
               and then Cert.SAN_Ext_Value.First <= Cert.SAN_Ext_Value.Last
               and then Can_Read (DER, Cert.SAN_Ext_Value.First,
                                  Cert.SAN_Ext_Value.Last -
                                    Cert.SAN_Ext_Value.First + 1)
            then
               declare
                  P : N32 := Cert.SAN_Ext_Value.First;
                  E : constant N32 := Cert.SAN_Ext_Value.Last;
               begin
                  while P <= E and then P <= DER'Last loop
                     pragma Loop_Variant (Increases => P);
                     pragma Loop_Invariant (P <= DER'Last);
                     pragma Loop_Invariant (DER'Last < N32'Last);
                     declare
                        Tag     : constant Byte := DER (P);
                        GN_Len  : N32;
                        Len_OK  : Boolean := True;
                        Saved_P : constant N32 := P with Ghost;
                     begin
                        P := P + 1;
                        if P > DER'Last then exit; end if;
                        Parse_Length (DER, P, GN_Len, Len_OK);
                        if not Len_OK then exit; end if;
                        if not Can_Read (DER, P, GN_Len) then exit; end if;
                        pragma Assert (P > Saved_P);
                        if Tag = GN_IP_ADDRESS and then GN_Len = 16 then
                           if IP6_SAN_Matches
                                ((First => P, Last => P + 15, Present => True),
                                 IP6)
                           then
                              return True;
                           end if;
                        end if;
                        P := P + GN_Len;
                     end;
                  end loop;
               end;
            end if;
            return False;
         end;
      end if;

      --  DNS hostname: check stored SANs first (fast path)
      for I in 1 .. Cert.SAN_Num loop
         if I <= Max_SANs and then Span_Matches (Cert.SANs (I)) then
            return True;
         end if;
      end loop;

      --  If we have more SANs than Max_SANs, walk the raw DER
      --  extension to find all dNSName entries.
      if Cert.SAN_Num >= Max_SANs
         and then Cert.SAN_Ext_Value.Present
         and then Cert.SAN_Ext_Value.First <= Cert.SAN_Ext_Value.Last
         and then Can_Read (DER, Cert.SAN_Ext_Value.First,
                            Cert.SAN_Ext_Value.Last -
                               Cert.SAN_Ext_Value.First + 1)
      then
         declare
            P   : N32 := Cert.SAN_Ext_Value.First;
            E   : constant N32 := Cert.SAN_Ext_Value.Last;
         begin
            while P <= E and then P <= DER'Last loop
               pragma Loop_Variant (Increases => P);
               pragma Loop_Invariant (P <= DER'Last);
               pragma Loop_Invariant (DER'Last < N32'Last);
               pragma Loop_Invariant (P < N32'Last);
               declare
                  Tag      : constant Byte := DER (P);
                  GN_Len   : N32;
                  Len_OK   : Boolean := True;
                  Saved_P  : constant N32 := P with Ghost;
               begin
                  P := P + 1;
                  if P > DER'Last then exit; end if;
                  Parse_Length (DER, P, GN_Len, Len_OK);
                  if not Len_OK then exit; end if;
                  if not Can_Read (DER, P, GN_Len) then exit; end if;
                  pragma Assert (P > Saved_P);

                  if Tag = GN_DNS_NAME and then GN_Len > 0 then
                     if Span_Matches ((First   => P,
                                       Last    => P + GN_Len - 1,
                                       Present => True))
                     then
                        return True;
                     end if;
                  end if;

                  P := P + GN_Len;
               end;
            end loop;
         end;
      end if;

      --  RFC 6125 §6.4.4: Fall back to Subject CN ONLY if NO subjectAltName
      --  extension is present at all (not even email/URI/otherName), and
      --  only when the CN looks like a DNS hostname.
      if not Cert.SAN_Ext_Value.Present
         and then not Cert.Bad_SAN
         and then Cert.SAN_Num = 0
         and then Cert.IP_SAN_Num = 0
         and then Cert.S_Subject_CN.Present
         and then Looks_Like_DNS_Name (Cert.S_Subject_CN)
      then
         return Span_Matches (Cert.S_Subject_CN);
      end if;

      return False;
   end Matches_Hostname;

   function Is_Self_Issued
     (Cert : Certificate;
      DER  : Byte_Seq) return Boolean
   is (Issuer_Matches (Cert, DER, Cert, DER));

   function AKI_Matches_SKI
     (Cert : Certificate;
      DER  : Byte_Seq) return Boolean
   is
      AKI : constant Span := Cert.S_Auth_Key_ID;
      SKI : constant Span := Cert.S_Subject_Key_ID;
   begin
      --  If either is absent, nothing to compare — vacuously true
      if not AKI.Present or not SKI.Present then
         return True;
      end if;
      return Spans_Equal (DER, AKI, SKI);
   end AKI_Matches_SKI;

   function CN_In_SAN
     (Cert : Certificate;
      DER  : Byte_Seq) return Boolean
   is


      --  Case-insensitive comparison of CN span against a SAN span
      function CI_Match (SAN_First : N32; SAN_Len : N32;
                         CN_First : N32; CN_Len : N32) return Boolean
      with Pre => DER'First = 0 and DER'Last < N32'Last
      is
      begin
         if SAN_Len = 0 or CN_Len = 0 then return False; end if;
         if SAN_Len /= CN_Len then return False; end if;
         if not Can_Read (DER, SAN_First, SAN_Len) then return False; end if;
         if not Can_Read (DER, CN_First, CN_Len) then return False; end if;
         --  Now: SAN_First + SAN_Len - 1 <= DER'Last
         --  and  CN_First  + CN_Len  - 1 <= DER'Last
         --  and  SAN_Len = CN_Len
         for J in N32 range 0 .. CN_Len - 1 loop
            pragma Loop_Invariant (J <= CN_Len - 1);
            pragma Loop_Invariant (CN_First + CN_Len - 1 <= DER'Last);
            pragma Loop_Invariant (SAN_First + SAN_Len - 1 <= DER'Last);
            if To_Lower (DER (CN_First + J)) /=
               To_Lower (DER (SAN_First + J))
            then
               return False;
            end if;
         end loop;
         return True;
      end CI_Match;

      function Single_CN_In_SAN (CN_First : N32; CN_Len : N32) return Boolean
      with Pre => DER'First = 0 and DER'Last < N32'Last
      is
      begin
         if CN_Len = 0 then
            return True;
         end if;
         if not Can_Read (DER, CN_First, CN_Len) then
            return False;
         end if;

         --  Check stored DNS SANs first (fast path)
         for I in 1 .. Cert.SAN_Num loop
            if I <= Max_SANs and then Cert.SANs (I).Present then
               if CI_Match (Cert.SANs (I).First,
                            Span_Length (Cert.SANs (I)),
                            CN_First, CN_Len)
               then
                  return True;
               end if;
            end if;
         end loop;

         --  Walk raw DER SAN extension for overflow SANs (>Max_SANs)
         if Cert.SAN_Num >= Max_SANs
            and then Cert.SAN_Ext_Value.Present
            and then Can_Read (DER, Cert.SAN_Ext_Value.First,
                               Cert.SAN_Ext_Value.Last -
                                  Cert.SAN_Ext_Value.First + 1)
         then
            declare
               P   : N32 := Cert.SAN_Ext_Value.First;
               E   : constant N32 := Cert.SAN_Ext_Value.Last;
            begin
               while P <= E and then P <= DER'Last loop
                  pragma Loop_Variant (Increases => P);
                  pragma Loop_Invariant (P <= DER'Last);
                  pragma Loop_Invariant (DER'Last < N32'Last);
                  pragma Loop_Invariant (P < N32'Last);
                  declare
                     Tag     : constant Byte := DER (P);
                     GN_Len  : N32;
                     Len_OK  : Boolean := True;
                     Saved_P : constant N32 := P with Ghost;
                  begin
                     P := P + 1;
                     if P > DER'Last then exit; end if;
                     Parse_Length (DER, P, GN_Len, Len_OK);
                     if not Len_OK then exit; end if;
                     if not Can_Read (DER, P, GN_Len) then exit; end if;
                     pragma Assert (P > Saved_P);
                     if Tag = GN_DNS_NAME and then GN_Len > 0 then
                        if CI_Match (P, GN_Len, CN_First, CN_Len) then
                           return True;
                        end if;
                     end if;
                     P := P + GN_Len;
                  end;
               end loop;
            end;
         end if;

         return False;
      end Single_CN_In_SAN;

      CN   : constant Span := Cert.S_Subject_CN;
      Subj : constant Span := Cert.S_Subject_Raw;
   begin
      --  Walk EVERY OID_CN attribute in Subject DN so multiple CN attributes
      --  cannot shadow an unlisted CN (X509-R7-M2).
      if Subj.Present and then Subj.Last >= Subj.First then
         declare
            SL : constant N32 := Span_Length (Subj);
         begin
            if SL > 0 and then Can_Read (DER, Subj.First, SL) then
               declare
                  P      : N32 := Subj.First;
                  E      : constant N32 := Subj.First + SL;
                  Set_L  : N32;
                  Set_E  : N32;
                  Seq_L  : N32;
                  Seq_E  : N32;
                  OID_L  : N32;
                  Val_L  : N32;
                  L_OK   : Boolean;
               begin
                  while P < E and then P <= DER'Last loop
                     pragma Loop_Variant (Decreases => E - P);
                     pragma Loop_Invariant (P >= Subj.First and P <= E);
                     if DER (P) /= TAG_SET then return False; end if;
                     P := P + 1;
                     if P > DER'Last then return False; end if;
                     L_OK := True;
                     Parse_Length (DER, P, Set_L, L_OK);
                     if not L_OK or else Set_L = 0 or else not Can_Read (DER, P, Set_L)
                       or else P + Set_L > E
                     then
                        return False;
                     end if;
                     Set_E := P + Set_L;
                     while P < Set_E and then P <= DER'Last loop
                        pragma Loop_Variant (Decreases => Set_E - P);
                        pragma Loop_Invariant (P >= Subj.First and P <= Set_E and Set_E <= E);
                        if DER (P) /= TAG_SEQUENCE then return False; end if;
                        P := P + 1;
                        if P > DER'Last then return False; end if;
                        L_OK := True;
                        Parse_Length (DER, P, Seq_L, L_OK);
                        if not L_OK or else Seq_L = 0 or else not Can_Read (DER, P, Seq_L)
                          or else P + Seq_L > Set_E
                        then
                           return False;
                        end if;
                        Seq_E := P + Seq_L;
                        if P >= Seq_E or else P > DER'Last or else DER (P) /= TAG_OID then
                           return False;
                        end if;
                        P := P + 1;
                        if P > DER'Last then return False; end if;
                        L_OK := True;
                        Parse_Length (DER, P, OID_L, L_OK);
                        if not L_OK or else OID_L = 0 or else not Can_Read (DER, P, OID_L)
                          or else P + OID_L >= Seq_E
                        then
                           return False;
                        end if;
                        declare
                           Is_CN : constant Boolean :=
                             OID_L = 3
                             and then DER (P) = 16#55#
                             and then DER (P + 1) = 16#04#
                             and then DER (P + 2) = 16#03#;
                        begin
                           P := P + OID_L;
                           if P >= Seq_E or else P > DER'Last then return False; end if;
                           P := P + 1;  --  value tag
                           if P > DER'Last then return False; end if;
                           L_OK := True;
                           Parse_Length (DER, P, Val_L, L_OK);
                           if not L_OK or else not Can_Read (DER, P, Val_L)
                             or else P + Val_L /= Seq_E
                           then
                              return False;
                           end if;
                           if Is_CN and then Val_L > 0 then
                              if not Single_CN_In_SAN (P, Val_L) then
                                 return False;
                              end if;
                           end if;
                        end;
                        P := Seq_E;
                     end loop;
                     P := Set_E;
                  end loop;
                  return True;
               end;
            end if;
         end;
      end if;

      --  Fallback when S_Subject_Raw is absent
      if not CN.Present or else CN.Last < CN.First then
         return True;
      end if;
      return Single_CN_In_SAN (CN.First, Span_Length (CN));
   end CN_In_SAN;

   --  RFC 5280 §7.1 / RFC 4518 §2.6.1: DirectoryString tag predicate.
   --  All four RFC 5280 DirectoryString encodings participate in
   --  cross-type normalized comparison: UTF8String (0x0C),
   --  PrintableString (0x13), UniversalString (0x1C), BMPString (0x1E).
   function Is_Dir_String_Tag (T : Byte) return Boolean is
     (T = 16#0C# or else T = 16#13# or else T = 16#1C# or else T = 16#1E#);

   --  Broader string-like tag predicate covering ALL X.680 ASN.1 string types
   --  (DirectoryString, TeletexString 0x14, IA5String 0x16, NumericString 0x12,
   --  VideotexString 0x15, GraphicString 0x19, VisibleString 0x1A,
   --  GeneralString 0x1B) for fail-closed excluded directoryName matching
   --  (prevents tag-smuggling bypass of exclusions).
   function Is_Excl_String_Tag (T : Byte) return Boolean is
     (Is_Dir_String_Tag (T)
      or else T in 16#12# | 16#14# | 16#15# | 16#16# | 16#19# | 16#1A# | 16#1B#);

   --  ASCII case-fold for Unicode code points (RFC 5280 §7.1 / BoringSSL).
   function Fold_ASCII_CP (CP : Unsigned_32) return Unsigned_32 is
     (if CP in 16#41# .. 16#5A# then CP + 32 else CP);

   --  Decode one Unicode scalar value from a string buffer.
   --  Rejects invalid UTF-8 (overlong, surrogates, > U+10FFFF, truncated),
   --  non-ASCII PrintableString/IA5String, UTF-16 surrogates in BMPString,
   --  and surrogates / > U+10FFFF / misaligned tails in UniversalString.
   procedure Next_Dir_Codepoint
     (D   : in     Byte_Seq;
      Tag : in     Byte;
      P   : in out N32;
      E   : in     N32;
      CP  :    out Unsigned_32;
      OK  :    out Boolean)
   with Pre  => D'First = 0 and then D'Last < N32'Last
                and then Is_Excl_String_Tag (Tag)
                and then P < E
                and then E <= D'Last + 1,
        Post => (if OK then P > P'Old and then P <= E else P = P'Old)
   is
      B0 : constant Byte := D (P);
   begin
      CP := 0;
      OK := False;

      if Tag = 16#13# or else Tag = 16#16# then
         --  PrintableString / IA5String: 7-bit ASCII
         if B0 >= 16#80# then
            return;
         end if;
         CP := Unsigned_32 (B0);
         P  := P + 1;
         OK := True;

      elsif Tag in 16#12# | 16#14# | 16#15# | 16#19# | 16#1A# | 16#1B# then
         --  Single-octet ASN.1 strings (T61, Numeric, Videotex, Graphic,
         --  Visible, General): decode one octet per character.
         CP := Unsigned_32 (B0);
         P  := P + 1;
         OK := True;

      elsif Tag = 16#0C# then
         --  UTF8String (RFC 3629 strict)
         if B0 < 16#80# then
            CP := Unsigned_32 (B0);
            P  := P + 1;
            OK := True;
         elsif B0 in 16#C2# .. 16#DF# then
            if E - P < 2 then return; end if;
            declare
               B1 : constant Byte := D (P + 1);
            begin
               if B1 not in 16#80# .. 16#BF# then return; end if;
               CP := Shift_Left (Unsigned_32 (B0 and 16#1F#), 6)
                     or Unsigned_32 (B1 and 16#3F#);
               P  := P + 2;
               OK := True;
            end;
         elsif B0 in 16#E0# .. 16#EF# then
            if E - P < 3 then return; end if;
            declare
               B1 : constant Byte := D (P + 1);
               B2 : constant Byte := D (P + 2);
            begin
               if B1 not in 16#80# .. 16#BF#
                 or else B2 not in 16#80# .. 16#BF#
               then
                  return;
               end if;
               if B0 = 16#E0# and then B1 < 16#A0# then return; end if;
               if B0 = 16#ED# and then B1 > 16#9F# then return; end if;
               CP := Shift_Left (Unsigned_32 (B0 and 16#0F#), 12)
                     or Shift_Left (Unsigned_32 (B1 and 16#3F#), 6)
                     or Unsigned_32 (B2 and 16#3F#);
               P  := P + 3;
               OK := True;
            end;
         elsif B0 in 16#F0# .. 16#F4# then
            if E - P < 4 then return; end if;
            declare
               B1 : constant Byte := D (P + 1);
               B2 : constant Byte := D (P + 2);
               B3 : constant Byte := D (P + 3);
            begin
               if B1 not in 16#80# .. 16#BF#
                 or else B2 not in 16#80# .. 16#BF#
                 or else B3 not in 16#80# .. 16#BF#
               then
                  return;
               end if;
               if B0 = 16#F0# and then B1 < 16#90# then return; end if;
               if B0 = 16#F4# and then B1 > 16#8F# then return; end if;
               CP := Shift_Left (Unsigned_32 (B0 and 16#07#), 18)
                     or Shift_Left (Unsigned_32 (B1 and 16#3F#), 12)
                     or Shift_Left (Unsigned_32 (B2 and 16#3F#), 6)
                     or Unsigned_32 (B3 and 16#3F#);
               P  := P + 4;
               OK := True;
            end;
         end if;

      elsif Tag = 16#1E# then
         --  BMPString: UTF-16BE (2 bytes per code point, no surrogates)
         if E - P < 2 then return; end if;
         declare
            CU : constant Unsigned_32 :=
              Shift_Left (Unsigned_32 (B0), 8) or Unsigned_32 (D (P + 1));
         begin
            if CU in 16#D800# .. 16#DFFF# then return; end if;
            CP := CU;
            P  := P + 2;
            OK := True;
         end;

      elsif Tag = 16#1C# then
         --  UniversalString: UTF-32BE (4 bytes per code point)
         if E - P < 4 then return; end if;
         declare
            U : constant Unsigned_32 :=
              Shift_Left (Unsigned_32 (B0), 24)
              or Shift_Left (Unsigned_32 (D (P + 1)), 16)
              or Shift_Left (Unsigned_32 (D (P + 2)), 8)
              or Unsigned_32 (D (P + 3));
         begin
            if U > 16#0010_FFFF# or else U in 16#D800# .. 16#DFFF# then
               return;
            end if;
            CP := U;
            P  := P + 4;
            OK := True;
         end;
      end if;
   end Next_Dir_Codepoint;

   --  Advance past zero or more ASCII SPACE (U+0020) code points ONLY.
   --  Per RFC 4518 §2.6.1 / RFC 5280 §7.1, TAB (0x09) is NOT insignificant
   --  whitespace and MUST NOT be stripped or collapsed.
   --  Returns OK = False if an invalid encoding is encountered at the
   --  next code point.
   procedure Consume_Spaces
     (D         : in     Byte_Seq;
      Tag       : in     Byte;
      P         : in out N32;
      E         : in     N32;
      Had_Space :    out Boolean;
      OK        :    out Boolean)
   with Pre  => D'First = 0 and then D'Last < N32'Last
                and then Is_Excl_String_Tag (Tag)
                and then P <= E
                and then E <= D'Last + 1,
        Post => P >= P'Old and then P <= E
   is
      Next_P : N32;
      CP     : Unsigned_32;
      Step_OK : Boolean;
   begin
      Had_Space := False;
      OK := True;
      while P < E loop
         pragma Loop_Variant (Decreases => E - P);
         pragma Loop_Invariant (P >= P'Loop_Entry and P <= E);
         Next_P := P;
         Next_Dir_Codepoint (D, Tag, Next_P, E, CP, Step_OK);
         if not Step_OK then
            OK := False;
            return;
         end if;
         if CP = 16#20# then
            Had_Space := True;
            P := Next_P;
         else
            return;
         end if;
      end loop;
   end Consume_Spaces;

   --  RFC 5280 §7.1: Compare two DirectoryString values with normalization.
   --  - Supports cross-type equality across UTF8String (0x0C),
   --    PrintableString (0x13), UniversalString (0x1C), and BMPString (0x1E)
   --  - ASCII case-insensitive (A-Z -> a-z)
   --  - Strips leading and trailing ASCII space (0x20 ONLY, never TAB 0x09)
   --  - Collapses internal runs of ASCII space (0x20) to a single space
   --  - Fails closed (False) on any malformed UTF-8 / surrogate / >U+10FFFF
   function Normalized_Dir_Equal
     (D1 : Byte_Seq; Tag1 : Byte; S1 : N32; L1 : N32;
      D2 : Byte_Seq; Tag2 : Byte; S2 : N32; L2 : N32;
      Fail_On_Error : Boolean := False) return Boolean
   with Pre => D1'First = 0 and then D1'Last < N32'Last
               and then D2'First = 0 and then D2'Last < N32'Last
               and then Is_Excl_String_Tag (Tag1)
               and then Is_Excl_String_Tag (Tag2)
               and then (L1 = 0 or else Can_Read (D1, S1, L1))
               and then (L2 = 0 or else Can_Read (D2, S2, L2))
   is
      P1 : N32 := (if L1 = 0 then 0 else S1);
      P2 : N32 := (if L2 = 0 then 0 else S2);
      E1 : constant N32 := (if L1 = 0 then 0 else S1 + L1);
      E2 : constant N32 := (if L2 = 0 then 0 else S2 + L2);
      CP1, CP2 : Unsigned_32;
      WS1, WS2 : Boolean;
      OK1, OK2 : Boolean;
   begin
      --  Strip leading ASCII spaces (0x20 only)
      Consume_Spaces (D1, Tag1, P1, E1, WS1, OK1);
      Consume_Spaces (D2, Tag2, P2, E2, WS2, OK2);
      if not OK1 or else not OK2 then
         return Fail_On_Error;
      end if;

      --  Both P1 and P2 now point at non-space code points (or end)
      while P1 < E1 and then P2 < E2 loop
         pragma Loop_Variant (Decreases => E1 - P1);
         pragma Loop_Invariant (P1 <= E1 and P2 <= E2);

         Next_Dir_Codepoint (D1, Tag1, P1, E1, CP1, OK1);
         Next_Dir_Codepoint (D2, Tag2, P2, E2, CP2, OK2);
         if not OK1 or else not OK2 then
            return Fail_On_Error;
         end if;

         if Fold_ASCII_CP (CP1) /= Fold_ASCII_CP (CP2) then
            return False;
         end if;

         --  Consume any following ASCII space run (0x20 only)
         Consume_Spaces (D1, Tag1, P1, E1, WS1, OK1);
         Consume_Spaces (D2, Tag2, P2, E2, WS2, OK2);
         if not OK1 or else not OK2 then
            return Fail_On_Error;
         end if;

         --  Trailing spaces at the end of both strings are ignored
         if P1 = E1 and then P2 = E2 then
            return True;
         end if;
         if P1 = E1 or else P2 = E2 then
            return False;
         end if;

         --  Internal space runs collapse to one space: both must agree on
         --  whether space occurred between consecutive non-space chars.
         if WS1 /= WS2 then
            return False;
         end if;
      end loop;

      return P1 = E1 and then P2 = E2;
   end Normalized_Dir_Equal;

   --  RFC 5280 7.1 attribute-value comparison and RDN walking. Package
   --  level so Issuer_Matches and Satisfies_Name_Constraints share them.
   --  Compare two attribute values.  For all four RFC 5280 DirectoryString
   --  types (UTF8String 0x0C, PrintableString 0x13, UniversalString 0x1C,
   --  BMPString 0x1E), use cross-type normalized comparison.  For everything
   --  else, use byte-exact comparison with matching tags.
   function Attr_Value_Equal
     (D1 : Byte_Seq; Tag1 : Byte; S1 : N32; L1 : N32;
      D2 : Byte_Seq; Tag2 : Byte; S2 : N32; L2 : N32) return Boolean
   with Pre => D1'First = 0 and D1'Last < N32'Last
               and D2'First = 0 and D2'Last < N32'Last
               and (L1 = 0 or else Can_Read (D1, S1, L1))
               and (L2 = 0 or else Can_Read (D2, S2, L2))
   is
   begin
      --  Both must be DirectoryString types for normalized comparison,
      --  or both IA5String (RFC 4517 caseIgnoreIA5Match, e.g. DC / emailAddress).
      if (Is_Dir_String_Tag (Tag1) and then Is_Dir_String_Tag (Tag2))
        or else (Tag1 = 16#16# and then Tag2 = 16#16#)
      then
         if L1 = 0 and then L2 = 0 then return True; end if;
         return Normalized_Dir_Equal (D1, Tag1, S1, L1, D2, Tag2, S2, L2);
      end if;

      --  Non-string: tags AND bytes must match (RFC 5280 7.1)
      if Tag1 /= Tag2 then return False; end if;
      if L1 /= L2 then return False; end if;
      if L1 = 0 then return True; end if;
      if not Can_Read (D1, S1, L1) then return False; end if;
      if not Can_Read (D2, S2, L2) then return False; end if;
      for I in N32 range 0 .. L1 - 1 loop
         pragma Loop_Invariant (S1 + I <= D1'Last);
         pragma Loop_Invariant (S2 + I <= D2'Last);
         if D1 (S1 + I) /= D2 (S2 + I) then
            return False;
         end if;
      end loop;
      return True;
   end Attr_Value_Equal;

   --  Walk a Name SEQUENCE and extract the next RDN's first ATV.
   --  P advances past the entire SET (RDN).
   --  Set_End is set so the caller can advance past multi-valued RDNs.
   --  Multi_Valued is True iff the SET contained more than one ATV.
   --  Multi-valued RDNs are rare (CABF baseline forbids them in
   --  TLS certs); the semantic-compare path treats them as
   --  non-matching since this routine only inspects the first ATV.
   procedure Next_ATV
     (DER          : in     Byte_Seq;
      P            : in out N32;
      E            : in     N32;
      OID_S        :    out N32;
      OID_L        :    out N32;
      Val_Tag      :    out Byte;
      Val_S        :    out N32;
      Val_L        :    out N32;
      Set_End      :    out N32;
      Multi_Valued :    out Boolean;
      OK           :    out Boolean)
   with Pre => DER'First = 0 and DER'Last < N32'Last
               and E <= DER'Last + 1
   is
      Set_Len, Seq_Len, OL, VL : N32;
      Loc_OK : Boolean := True;
      End_Of_First_ATV : N32;
   begin
      OID_S := 0; OID_L := 0;
      Val_Tag := 0; Val_S := 0; Val_L := 0;
      Set_End := P; Multi_Valued := False; OK := False;
      if P >= E or P > DER'Last then return; end if;
      --  SET { SEQUENCE { OID, value } }
      if DER (P) /= TAG_SET then return; end if;
      P := P + 1;
      if P > DER'Last then return; end if;
      Parse_Length (DER, P, Set_Len, Loc_OK);
      if not Loc_OK or else Set_Len = 0
        or else not Can_Read (DER, P, Set_Len)
        or else P + Set_Len > E
      then
         return;
      end if;
      Set_End := P + Set_Len;
      --  SEQUENCE inside SET
      if P >= Set_End or else P > DER'Last or else DER (P) /= TAG_SEQUENCE then
         return;
      end if;
      P := P + 1;
      if P > DER'Last then return; end if;
      Parse_Length (DER, P, Seq_Len, Loc_OK);
      if not Loc_OK or else Seq_Len = 0 then return; end if;
      if not Can_Read (DER, P, Seq_Len) or else P + Seq_Len > Set_End then
         return;
      end if;
      End_Of_First_ATV := P + Seq_Len;
      --  OID
      if P >= End_Of_First_ATV or else P > DER'Last or else DER (P) /= TAG_OID then
         return;
      end if;
      P := P + 1;
      if P > DER'Last then return; end if;
      Parse_Length (DER, P, OL, Loc_OK);
      if not Loc_OK or else OL = 0 then return; end if;
      OID_S := P;
      OID_L := OL;
      Skip (DER, P, OL, Loc_OK);
      if not Loc_OK or else P >= End_Of_First_ATV then return; end if;
      --  Value (any tag)
      if P > DER'Last then return; end if;
      Val_Tag := DER (P);
      P := P + 1;
      if P > DER'Last then return; end if;
      Parse_Length (DER, P, VL, Loc_OK);
      if not Loc_OK or else not Can_Read (DER, P, VL) then return; end if;
      if P + VL /= End_Of_First_ATV then return; end if;
      Val_S := P;
      Val_L := VL;
      --  Multi-valued check: bytes remain in the SET past the first
      --  ATV's SEQUENCE? If so, more ATVs are present.
      Multi_Valued := End_Of_First_ATV < Set_End;
      --  Advance P to end of SET (skip entire RDN)
      P := Set_End;
      OK := True;
   end Next_ATV;

   function DN_Spans_Equal
     (A_DER : Byte_Seq;
      A     : Span;
      B_DER : Byte_Seq;
      B     : Span) return Boolean
   is
      Cert_DER    : Byte_Seq renames A_DER;
      Issuer_DER  : Byte_Seq renames B_DER;
      Cert_Issuer : constant Span := A;
      Issuer_Subj : constant Span := B;

      CI_Len : N32;
      IS_Len : N32;
   begin  --  DN_Spans_Equal
      if not Cert_Issuer.Present or not Issuer_Subj.Present then
         return False;
      end if;
      if Cert_Issuer.Last < Cert_Issuer.First
        or else Issuer_Subj.Last < Issuer_Subj.First
        or else Cert_Issuer.Last > Cert_DER'Last
        or else Issuer_Subj.Last > Issuer_DER'Last
      then
         return False;
      end if;
      CI_Len := Span_Length (Cert_Issuer);
      IS_Len := Span_Length (Issuer_Subj);

      --  Fast path: byte-exact match
      if CI_Len = IS_Len and then CI_Len > 0
         and then Can_Read (Cert_DER, Cert_Issuer.First, CI_Len)
         and then Can_Read (Issuer_DER, Issuer_Subj.First, IS_Len)
         and then CI_Len - 1 <= Cert_DER'Last - Cert_Issuer.First
         and then IS_Len - 1 <= Issuer_DER'Last - Issuer_Subj.First
      then
         declare
            Exact : Boolean := True;
         begin
            for I in N32 range 0 .. CI_Len - 1 loop
               pragma Loop_Invariant (I <= CI_Len - 1);
               if Cert_DER (Cert_Issuer.First + I) /=
                  Issuer_DER (Issuer_Subj.First + I)
               then
                  Exact := False;
                  exit;
               end if;
            end loop;
            if Exact then
               return True;
            end if;
         end;
      end if;

      --  Both empty = unreachable with First <= Last above, fail closed
      if CI_Len = 0 or IS_Len = 0 then
         return False;
      end if;
      if not Can_Read (Cert_DER, Cert_Issuer.First, CI_Len) then
         return False;
      end if;
      if not Can_Read (Issuer_DER, Issuer_Subj.First, IS_Len) then
         return False;
      end if;

      --  Semantic comparison: walk RDNs in parallel
      declare
         P1 : N32 := Cert_Issuer.First;
         P2 : N32 := Issuer_Subj.First;
         E1 : constant N32 := Cert_Issuer.First + CI_Len;
         E2 : constant N32 := Issuer_Subj.First + IS_Len;
         OID_S1, OID_S2 : N32;
         OID_L1, OID_L2 : N32;
         VT1, VT2       : Byte;
         VS1, VS2       : N32;
         VL1, VL2       : N32;
         SE1, SE2       : N32;
         MV1, MV2       : Boolean;
         OK1, OK2       : Boolean;
         Fuel           : N32 := CI_Len + IS_Len;
      begin
         while P1 < E1 and then P2 < E2 loop
            pragma Loop_Variant (Decreases => Fuel);
            pragma Loop_Invariant
              (P1 >= Cert_DER'First and P2 >= Issuer_DER'First);

            declare
               Old_P1 : constant N32 := P1;
               Old_P2 : constant N32 := P2;
            begin
               pragma Warnings (Off, """SE1"" is set by ""Next_ATV"" but not used");
               Next_ATV (Cert_DER, P1, E1,
                         OID_S1, OID_L1, VT1, VS1, VL1, SE1, MV1, OK1);
               pragma Warnings (On, """SE1"" is set by ""Next_ATV"" but not used");
               pragma Warnings (Off, """SE2"" is set by ""Next_ATV"" but not used");
               Next_ATV (Issuer_DER, P2, E2,
                         OID_S2, OID_L2, VT2, VS2, VL2, SE2, MV2, OK2);
               pragma Warnings (On, """SE2"" is set by ""Next_ATV"" but not used");

               if not OK1 or not OK2 then
                  return False;
               end if;

               --  Multi-valued RDN: only the first ATV is exposed by
               --  Next_ATV; comparing here would silently ignore the
               --  remaining ATVs (name-confusion primitive). Reject
               --  semantic-compare on multi-valued; the byte-exact
               --  fast-path above already covered the only safe case.
               if MV1 or MV2 then
                  return False;
               end if;

               --  Ensure forward progress
               if P1 <= Old_P1 or P2 <= Old_P2 then
                  return False;
               end if;
            end;
            if Fuel = 0 then
               return False;
            end if;
            Fuel := Fuel - 1;

            --  OIDs must match exactly
            if OID_L1 /= OID_L2 then
               return False;
            end if;
            if OID_L1 > 0
               and then Can_Read (Cert_DER, OID_S1, OID_L1)
               and then Can_Read (Issuer_DER, OID_S2, OID_L2)
               and then OID_L1 - 1 <= Cert_DER'Last - OID_S1
               and then OID_L2 - 1 <= Issuer_DER'Last - OID_S2
            then
               for I in N32 range 0 .. OID_L1 - 1 loop
                  pragma Loop_Invariant (I <= OID_L1 - 1);
                  if I > Cert_DER'Last - OID_S1
                     or else I > Issuer_DER'Last - OID_S2
                  then
                     return False;
                  elsif Cert_DER (OID_S1 + I) /= Issuer_DER (OID_S2 + I) then
                     return False;
                  end if;
               end loop;
            end if;

            --  Values must match (with normalization for strings)
            if (VL1 > 0 and then not Can_Read (Cert_DER, VS1, VL1))
               or (VL2 > 0 and then not Can_Read (Issuer_DER, VS2, VL2))
            then
               return False;
            end if;
            if not Attr_Value_Equal
              (Cert_DER, VT1, VS1, VL1,
               Issuer_DER, VT2, VS2, VL2)
            then
               return False;
            end if;
         end loop;
         --  Both exhausted = match; one exhausted = mismatch
         return P1 >= E1 and P2 >= E2;
      end;
   end DN_Spans_Equal;

   function Issuer_Matches
     (Cert       : Certificate;
      Cert_DER   : Byte_Seq;
      Issuer     : Certificate;
      Issuer_DER : Byte_Seq) return Boolean
   is (DN_Spans_Equal (Cert_DER, Cert.S_Issuer_Raw, Issuer_DER, Issuer.S_Subject_Raw));

   function Satisfies_Name_Constraints
     (Cert           : Certificate;
      Cert_DER       : Byte_Seq;
      Issuer         : Certificate;
      Issuer_DER     : Byte_Seq;
      Force_Check_CN : Boolean := False) return Boolean
   is
      --  Case-insensitive lower-case conversion for a Byte


      --  Check if a cert DNS name (in Cert_DER) ends with a constraint
      --  DNS name (in Issuer_DER).  Per RFC 5280, "example.com" matches
      --  "example.com" exactly, and "foo.example.com" matches because
      --  it ends with ".example.com".
      --  Also handles wildcard SANs: "*.example.com" is constrained by
      --  testing the base domain "example.com".  This is deliberately
      --  conservative: a wildcard must not satisfy a narrower permitted
      --  subtree such as "bar.example.com", because it could also match
      --  names outside that subtree.
      --  A constraint with a leading dot (".example.com") is malformed:
      --  RFC 5280 4.2.1.10 allows the leading period for URI constraints
      --  only. Valid_General_Subtrees (enforced once in X509.Parse and required
      --  via Pre => Name_Constraints_Vetted) rejects the certificate outright
      --  (before this the dot was compared literally, which happened to
      --  fail closed on the permitted side but failed OPEN on the
      --  excluded side).
      function DNS_Matches_Constraint
        (DNS_Span   : Span;
         Cons_First : N32;
         Cons_Len   : N32;
         Excluded   : Boolean) return Boolean
      with Pre => Cert_DER'First = 0 and Cert_DER'Last < N32'Last
                  and Issuer_DER'First = 0 and Issuer_DER'Last < N32'Last,
           Subprogram_Variant => (Decreases => Span_Length (DNS_Span))
      is
         DNS_Len : constant N32 := Span_Length (DNS_Span);
      begin
         if DNS_Len = 0 or Cons_Len = 0 then
            return False;
         end if;
         if not Can_Read (Cert_DER, DNS_Span.First, DNS_Len) then
            return False;
         end if;
         if not Can_Read (Issuer_DER, Cons_First, Cons_Len) then
            return False;
         end if;

         --  Handle wildcard SANs: "*.example.com".  The wildcard base
         --  domain is "example.com" (after "*.").  It matches only when
         --  that base itself is within the constraint.
         if DNS_Len >= 3
            and then Cert_DER (DNS_Span.First) = 16#2A#      --  '*'
            and then Cert_DER (DNS_Span.First + 1) = 16#2E#  --  '.'
         then
            declare
               --  Base = everything after "*."
               Base_First : constant N32 := DNS_Span.First + 2;
               Base_Len   : constant N32 := DNS_Len - 2;
               Base_Span  : constant Span :=
                  (First => Base_First, Last => Base_First + Base_Len - 1,
                   Present => True);
            begin
               if DNS_Matches_Constraint
                    (Base_Span, Cons_First, Cons_Len, Excluded)
               then
                  return True;
               end if;

               --  For excluded subtrees, also reject a wildcard SAN when
               --  the excluded constraint is one concrete name that the
               --  wildcard could match.  Example: "*.example.com" must be
               --  rejected by an excluded "bar.example.com" constraint for
               --  the peer name bar.example.com.
               if Excluded and then Cons_Len > Base_Len then
                  declare
                     Suffix_Start : constant N32 :=
                        Cons_First + Cons_Len - Base_Len;
                     Dot_Pos      : constant N32 := Suffix_Start - 1;
                  begin
                     if Dot_Pos >= Issuer_DER'First
                        and then Dot_Pos <= Issuer_DER'Last
                        and then Issuer_DER (Dot_Pos) = 16#2E#
                        and then Suffix_Start <= Issuer_DER'Last
                        and then Base_First <= Cert_DER'Last
                        and then Base_Len - 1 <= Issuer_DER'Last - Suffix_Start
                        and then Base_Len - 1 <= Cert_DER'Last - Base_First
                     then
                        declare
                           Issuer_Pos : N32 := Suffix_Start;
                           Cert_Pos   : N32 := Base_First;
                        begin
                           for I in N32 range 0 .. Base_Len - 1 loop
                              pragma Loop_Invariant (I <= Base_Len - 1);
                              pragma Loop_Invariant (Issuer_Pos <= Issuer_DER'Last);
                              pragma Loop_Invariant (Cert_Pos <= Cert_DER'Last);

                              if To_Lower (Issuer_DER (Issuer_Pos)) /=
                                 To_Lower (Cert_DER (Cert_Pos))
                              then
                                 return False;
                              end if;

                              if I < Base_Len - 1 then
                                 if Issuer_Pos < Issuer_DER'Last
                                    and then Cert_Pos < Cert_DER'Last
                                 then
                                    Issuer_Pos := Issuer_Pos + 1;
                                    Cert_Pos := Cert_Pos + 1;
                                 else
                                    return False;
                                 end if;
                              end if;
                           end loop;
                        end;
                        return True;
                     end if;
                  end;
               end if;

               return False;
            end;
         end if;

         --  Exact length match: compare directly
         if DNS_Len = Cons_Len then
            for I in N32 range 0 .. DNS_Len - 1 loop
               pragma Loop_Invariant (DNS_Span.First + I <= Cert_DER'Last);
               pragma Loop_Invariant (Cons_First + I <= Issuer_DER'Last);
               if To_Lower (Cert_DER (DNS_Span.First + I)) /=
                  To_Lower (Issuer_DER (Cons_First + I))
               then
                  return False;
               end if;
            end loop;
            return True;
         end if;

         --  DNS name must be longer than constraint and end with
         --  "." + constraint.  E.g. DNS="foo.example.com", constraint=
         --  "example.com" => check DNS ends with ".example.com".
         if DNS_Len <= Cons_Len then
            return False;
         end if;
         --  The byte just before the suffix must be '.'
         declare
            Suffix_Start : constant N32 := DNS_Span.First + DNS_Len - Cons_Len;
            Dot_Pos      : constant N32 := Suffix_Start - 1;
         begin
            if Dot_Pos < Cert_DER'First or Dot_Pos > Cert_DER'Last then
               return False;
            end if;
            if Cert_DER (Dot_Pos) /= 16#2E# then  --  '.'
               return False;
            end if;
            if Suffix_Start > Cert_DER'Last
               or else Cons_First > Issuer_DER'Last
            then
               return False;
            end if;
            if Cons_Len - 1 > Cert_DER'Last - Suffix_Start
               or else Cons_Len - 1 > Issuer_DER'Last - Cons_First
            then
               return False;
            end if;
            --  Compare suffix
            declare
               Cert_Pos   : N32 := Suffix_Start;
               Issuer_Pos : N32 := Cons_First;
            begin
               for I in N32 range 0 .. Cons_Len - 1 loop
                  pragma Loop_Invariant (I <= Cons_Len - 1);
                  pragma Loop_Invariant (Cert_Pos <= Cert_DER'Last);
                  pragma Loop_Invariant (Issuer_Pos <= Issuer_DER'Last);

                  if To_Lower (Cert_DER (Cert_Pos)) /=
                     To_Lower (Issuer_DER (Issuer_Pos))
                  then
                     return False;
                  end if;

                  if I < Cons_Len - 1 then
                     if Cert_Pos < Cert_DER'Last
                        and then Issuer_Pos < Issuer_DER'Last
                     then
                        Cert_Pos := Cert_Pos + 1;
                        Issuer_Pos := Issuer_Pos + 1;
                     else
                        return False;
                     end if;
                  end if;
               end loop;
            end;
            return True;
         end;
      end DNS_Matches_Constraint;

      --  Walk a subtrees span in Issuer_DER and check if any dNSName
      --  entry matches the given cert DNS SAN entry.
      --  Returns True if at least one dNSName constraint in the subtrees
      --  matches the cert DNS name.
      function Any_DNS_Constraint_Matches
        (Subtrees : Span;
         DNS_Span : Span;
         Excluded : Boolean) return Boolean
      with Pre => Issuer_DER'First = 0 and Issuer_DER'Last < N32'Last
                  and Cert_DER'First = 0 and Cert_DER'Last < N32'Last
      is
         P     : N32;
         S_End : N32;
         OK    : Boolean := True;
      begin
         if not Subtrees.Present then
            return False;
         end if;
         P := Subtrees.First;
         S_End := Subtrees.Last + 1;
         --  Walk GeneralSubtree SEQUENCE entries
         while OK and then P < S_End and then P <= Issuer_DER'Last loop
            pragma Loop_Invariant
              (Issuer_DER'First = 0 and Issuer_DER'Last < N32'Last);
            pragma Loop_Invariant (P >= Issuer_DER'First and P < S_End);
            pragma Loop_Variant (Decreases => S_End - P);
            --  Each GeneralSubtree is a SEQUENCE
            if Issuer_DER (P) /= TAG_SEQUENCE then
               exit;
            end if;
            declare
               GS_Len  : N32;
               GS_End  : N32;
               GS_OK   : Boolean := True;
               GS_P    : N32;
            begin
               GS_P := P + 1;
               if GS_P > Issuer_DER'Last then exit; end if;
               Parse_Length (Issuer_DER, GS_P, GS_Len, GS_OK);
               if not GS_OK or else not Can_Read (Issuer_DER, GS_P, GS_Len)
               then
                  exit;
               end if;
               GS_End := GS_P + GS_Len;
               --  Ensure forward progress
               if GS_End <= P then exit; end if;
               --  First element is GeneralName base.
               --  dNSName (GN_DNS_NAME, context tag 2, primitive).
               if GS_P <= Issuer_DER'Last
                  and then Issuer_DER (GS_P) = GN_DNS_NAME
               then
                  declare
                     DN_Len : N32;
                     DN_OK  : Boolean := True;
                     DN_P   : N32 := GS_P + 1;
                  begin
                     if DN_P <= Issuer_DER'Last then
                        Parse_Length (Issuer_DER, DN_P, DN_Len, DN_OK);
                        if DN_OK and then DN_Len > 0
                           and then Can_Read (Issuer_DER, DN_P, DN_Len)
                        then
                           if DNS_Matches_Constraint
                                (DNS_Span, DN_P, DN_Len, Excluded)
                           then
                              return True;
                           end if;
                        end if;
                     end if;
                  end;
               end if;
               --  Advance past this GeneralSubtree
               P := GS_End;
            end;
         end loop;
         return False;
      end Any_DNS_Constraint_Matches;

      --  Check if a subtrees span contains any dNSName entries at all
      function Has_DNS_Constraints (Subtrees : Span) return Boolean
      is (Walk_Subtrees_Has_Tag (Issuer_DER, Subtrees, GN_DNS_NAME))
      with Pre => Issuer_DER'First = 0 and Issuer_DER'Last < N32'Last;

      --  Check if an IP SAN (4 or 16 bytes) matches an IP name constraint
      --  (8 or 32 bytes: IP address || network mask).
      --  Match: (SAN_IP[i] AND mask[i]) == (constraint_IP[i] AND mask[i])
      function IP_Matches_Constraint
        (IP_Span    : Span;
         Cons_First : N32;
         Cons_Len   : N32) return Boolean
      with Pre => Cert_DER'First = 0 and Cert_DER'Last < N32'Last
                  and Issuer_DER'First = 0 and Issuer_DER'Last < N32'Last
      is
         IP_Len : constant N32 := Span_Length (IP_Span);
      begin
         --  IPv4 SAN (4) matches IPv4 constraint (8)
         --  IPv6 SAN (16) matches IPv6 constraint (32)
         if not ((IP_Len = 4 and Cons_Len = 8)
                 or (IP_Len = 16 and Cons_Len = 32))
         then
            return False;
         end if;
         if not Can_Read (Cert_DER, IP_Span.First, IP_Len) then
            return False;
         end if;
         if not Can_Read (Issuer_DER, Cons_First, Cons_Len) then
            return False;
         end if;
         --  Compare: (SAN[i] & mask[i]) == (constraint[i] & mask[i])
         for I in N32 range 0 .. IP_Len - 1 loop
            pragma Loop_Invariant (IP_Span.First + I <= Cert_DER'Last);
            pragma Loop_Invariant (Cons_First + I <= Issuer_DER'Last);
            pragma Loop_Invariant (Cons_First + IP_Len + I <= Issuer_DER'Last);
            declare
               Mask : constant Byte :=
                  Issuer_DER (Cons_First + IP_Len + I);
            begin
               if (Cert_DER (IP_Span.First + I) and Mask) /=
                  (Issuer_DER (Cons_First + I) and Mask)
               then
                  return False;
               end if;
            end;
         end loop;
         return True;
      end IP_Matches_Constraint;

      --  Walk subtrees and check if any iPAddress constraint matches
      --  the given cert IP SAN.
      function Any_IP_Constraint_Matches
        (Subtrees : Span;
         IP_Span  : Span) return Boolean
      with Pre => Issuer_DER'First = 0 and Issuer_DER'Last < N32'Last
                  and Cert_DER'First = 0 and Cert_DER'Last < N32'Last
      is
         P     : N32;
         S_End : N32;
         OK    : Boolean := True;
      begin
         if not Subtrees.Present then
            return False;
         end if;
         P := Subtrees.First;
         S_End := Subtrees.Last + 1;
         while OK and then P < S_End and then P <= Issuer_DER'Last loop
            pragma Loop_Invariant
              (Issuer_DER'First = 0 and Issuer_DER'Last < N32'Last);
            pragma Loop_Invariant
              (Cert_DER'First = 0 and Cert_DER'Last < N32'Last);
            pragma Loop_Invariant (P >= Issuer_DER'First and P < S_End);
            pragma Loop_Variant (Decreases => S_End - P);
            if Issuer_DER (P) /= TAG_SEQUENCE then
               exit;
            end if;
            declare
               GS_Len : N32;
               GS_OK  : Boolean := True;
               GS_P   : N32;
               Old_P  : constant N32 := P with Ghost;
            begin
               GS_P := P + 1;
               if GS_P > Issuer_DER'Last then exit; end if;
               Parse_Length (Issuer_DER, GS_P, GS_Len, GS_OK);
               if not GS_OK or else not Can_Read (Issuer_DER, GS_P, GS_Len)
               then
                  exit;
               end if;
               if GS_P + GS_Len <= P then exit; end if;
               pragma Assert (GS_P + GS_Len > Old_P);
               --  iPAddress (GN_IP_ADDRESS, context tag 7, primitive)
               if GS_P <= Issuer_DER'Last
                  and then Issuer_DER (GS_P) = GN_IP_ADDRESS
               then
                  declare
                     IP_Len_Val : N32;
                     IP_OK  : Boolean := True;
                     IP_P   : N32 := GS_P + 1;
                  begin
                     if IP_P <= Issuer_DER'Last then
                        Parse_Length (Issuer_DER, IP_P, IP_Len_Val, IP_OK);
                        if IP_OK and then IP_Len_Val > 0
                           and then Can_Read (Issuer_DER, IP_P, IP_Len_Val)
                        then
                           if IP_Matches_Constraint
                                (IP_Span, IP_P, IP_Len_Val)
                           then
                              return True;
                           end if;
                        end if;
                     end if;
                  end;
               end if;
               P := GS_P + GS_Len;
            end;
         end loop;
         return False;
      end Any_IP_Constraint_Matches;

      --  Check if subtrees contain any iPAddress constraints
      function Has_IP_Constraints (Subtrees : Span) return Boolean
      is (Walk_Subtrees_Has_Tag (Issuer_DER, Subtrees, GN_IP_ADDRESS))
      with Pre => Issuer_DER'First = 0 and Issuer_DER'Last < N32'Last;

      function Has_Tag_In_Subtrees
        (Subtrees : Span; Tag : Byte) return Boolean
      is (Walk_Subtrees_Has_Tag (Issuer_DER, Subtrees, Tag))
      with Pre => Issuer_DER'First = 0 and Issuer_DER'Last < N32'Last;

      --  Check if a directoryName SAN in Cert_DER matches a
      --  directoryName constraint in the NC subtrees (Issuer_DER).
      --  Matching: the constraint DN content must byte-equal the
      --  SAN DN content (or be a prefix for subtree matching).
      --  RFC 5280 4.2.1.10: a directoryName is within a subtree when the
      --  constraint's RDN sequence is a prefix of the name's RDN sequence,
      --  RDN by RDN under the 7.1 rules (same attribute type; string
      --  values compared through Attr_Value_Equal, as Issuer_Matches does).
      --  Operands are Name SEQUENCE contents (RDN sequences without the
      --  outer header). An empty constraint matches every name.
      function DN_In_Subtree
        (Name_First : N32;   --  name content start in Cert_DER
         Name_Len   : N32;
         Cons_First : N32;   --  constraint content start in Issuer_DER
         Cons_Len   : N32;
         Excluded   : Boolean) return Boolean
      with Pre => Cert_DER'First = 0 and Cert_DER'Last < N32'Last
                  and Issuer_DER'First = 0 and Issuer_DER'Last < N32'Last
      is
      begin
         if Cons_Len = 0 then
            return True;
         end if;
         if Name_Len = 0 then
            return False;
         end if;
         if not Can_Read (Cert_DER, Name_First, Name_Len)
           or else not Can_Read (Issuer_DER, Cons_First, Cons_Len)
         then
            return Excluded;
         end if;
         declare
            P1 : N32 := Name_First;
            P2 : N32 := Cons_First;
            E1 : constant N32 := Name_First + Name_Len;
            E2 : constant N32 := Cons_First + Cons_Len;
            OID_S1, OID_S2 : N32;
            OID_L1, OID_L2 : N32;
            VT1, VT2       : Byte;
            VS1, VS2       : N32;
            VL1, VL2       : N32;
            SE1, SE2       : N32;
            MV1, MV2       : Boolean;
            OK1, OK2       : Boolean;
            Fuel           : N32 := Cons_Len;
         begin
            --  The constraint drives: every one of its RDNs must be
            --  matched by the corresponding RDN of the name.
            while P2 < E2 loop
               pragma Loop_Variant (Decreases => Fuel);
               pragma Loop_Invariant
                 (P1 >= Cert_DER'First and P2 >= Issuer_DER'First);
               if P1 >= E1 then
                  return False;   --  name is shorter than the constraint
               end if;
               declare
                  Old_P1 : constant N32 := P1;
                  Old_P2 : constant N32 := P2;
               begin
                  pragma Warnings (Off, """SE1"" is set by ""Next_ATV"" but not used");
                  Next_ATV (Cert_DER, P1, E1,
                            OID_S1, OID_L1, VT1, VS1, VL1, SE1, MV1, OK1);
                  pragma Warnings (On, """SE1"" is set by ""Next_ATV"" but not used");
                  pragma Warnings (Off, """SE2"" is set by ""Next_ATV"" but not used");
                  Next_ATV (Issuer_DER, P2, E2,
                            OID_S2, OID_L2, VT2, VS2, VL2, SE2, MV2, OK2);
                  pragma Warnings (On, """SE2"" is set by ""Next_ATV"" but not used");
                  if not OK1 or not OK2 or MV1 or MV2 then
                     return Excluded;
                  end if;
                  if P1 <= Old_P1 or P2 <= Old_P2 then
                     return Excluded;
                  end if;
               end;
               if Fuel = 0 then
                  return Excluded;
               end if;
               Fuel := Fuel - 1;
               if OID_L1 /= OID_L2 then
                  return False;
               end if;
               if OID_L1 > 0
                  and then Can_Read (Cert_DER, OID_S1, OID_L1)
                  and then Can_Read (Issuer_DER, OID_S2, OID_L2)
                  and then OID_L1 - 1 <= Cert_DER'Last - OID_S1
                  and then OID_L2 - 1 <= Issuer_DER'Last - OID_S2
               then
                  for I in N32 range 0 .. OID_L1 - 1 loop
                     pragma Loop_Invariant (I <= OID_L1 - 1);
                     if I > Cert_DER'Last - OID_S1
                        or else I > Issuer_DER'Last - OID_S2
                     then
                        return Excluded;
                     elsif Cert_DER (OID_S1 + I) /= Issuer_DER (OID_S2 + I) then
                        return False;
                     end if;
                  end loop;
               end if;
               if (VL1 > 0 and then not Can_Read (Cert_DER, VS1, VL1))
                  or (VL2 > 0 and then not Can_Read (Issuer_DER, VS2, VL2))
               then
                  return Excluded;
               end if;
               if not Attr_Value_Equal
                 (Cert_DER, VT1, VS1, VL1,
                  Issuer_DER, VT2, VS2, VL2)
               then
                  --  Under Excluded => True, prevent tag-smuggling bypass
                  --  (e.g. T61String/IA5String vs UTF8String/PrintableString)
                  --  by cross-matching all string-like ASN.1 tags case-insensitively.
                  if not (Excluded
                          and then Is_Excl_String_Tag (VT1)
                          and then Is_Excl_String_Tag (VT2)
                          and then Normalized_Dir_Equal
                            (Cert_DER, VT1, VS1, VL1,
                             Issuer_DER, VT2, VS2, VL2,
                             Fail_On_Error => True))
                  then
                     return False;
                  end if;
               end if;
            end loop;
            return True;
         end;
      end DN_In_Subtree;

      --  A GeneralName dirName [4] carries the full Name SEQUENCE TLV;
      --  step over its header to the RDN-sequence content.
      procedure Name_Content
        (DER   : in     Byte_Seq;
         First : in     N32;
         Len   : in     N32;
         C_First : out  N32;
         C_Len   : out  N32;
         OK      : out  Boolean)
      with Pre => DER'First = 0 and DER'Last < N32'Last
      is
         P    : N32 := First + 1;
         L    : N32;
         L_OK : Boolean := True;
      begin
         C_First := 0; C_Len := 0; OK := False;
         if Len < 2 or else not Can_Read (DER, First, Len)
           or else DER (First) /= TAG_SEQUENCE or else P > DER'Last
         then
            return;
         end if;
         Parse_Length (DER, P, L, L_OK);
         if not L_OK or else not Can_Read (DER, P, L) or else P + L /= First + Len then
            return;
         end if;
         C_First := P; C_Len := L; OK := True;
      end Name_Content;

      --  dirName match: constraint [4] content (a Name TLV) against a
      --  name given as RDN-sequence content.
      function DirName_Matches_Constraint
        (DN_First   : N32;   --  name content start in Cert_DER
         DN_Len     : N32;   --  name content length
         Cons_First : N32;   --  constraint [4] content start in Issuer_DER
         Cons_Len   : N32;   --  constraint [4] content length
         Excluded   : Boolean)
        return Boolean
      with Pre => Cert_DER'First = 0 and Cert_DER'Last < N32'Last
                  and Issuer_DER'First = 0 and Issuer_DER'Last < N32'Last
      is
         CF, CL : N32;
         C_OK   : Boolean;
      begin
         Name_Content (Issuer_DER, Cons_First, Cons_Len, CF, CL, C_OK);
         if not C_OK then
            return Excluded;
         end if;
         return DN_In_Subtree (DN_First, DN_Len, CF, CL, Excluded);
      end DirName_Matches_Constraint;

      function Any_DirName_Constraint_Matches
        (Subtrees : Span;
         DN_First : N32;
         DN_Len   : N32;
         Excluded : Boolean) return Boolean
      with Pre => Issuer_DER'First = 0 and Issuer_DER'Last < N32'Last
                  and Cert_DER'First = 0 and Cert_DER'Last < N32'Last
      is
         P     : N32;
         S_End : N32;
         OK    : Boolean := True;
      begin
         if not Subtrees.Present then
            return False;
         end if;
         P := Subtrees.First;
         S_End := Subtrees.Last + 1;
         while OK and then P < S_End and then P <= Issuer_DER'Last loop
            pragma Loop_Invariant
              (Issuer_DER'First = 0 and Issuer_DER'Last < N32'Last);
            pragma Loop_Invariant
              (Cert_DER'First = 0 and Cert_DER'Last < N32'Last);
            pragma Loop_Invariant (P >= Issuer_DER'First and P < S_End);
            pragma Loop_Variant (Decreases => S_End - P);
            if Issuer_DER (P) /= TAG_SEQUENCE then
               return Excluded;
            end if;
            declare
               GS_Len : N32;
               GS_OK  : Boolean := True;
               GS_P   : N32;
               Old_P  : constant N32 := P with Ghost;
            begin
               GS_P := P + 1;
               if GS_P > Issuer_DER'Last then return Excluded; end if;
               Parse_Length (Issuer_DER, GS_P, GS_Len, GS_OK);
               if not GS_OK or else not Can_Read (Issuer_DER, GS_P, GS_Len)
               then
                  return Excluded;
               end if;
               if GS_P + GS_Len <= P then return Excluded; end if;
               pragma Assert (GS_P + GS_Len > Old_P);
               --  directoryName (GN_DIR_NAME)
               if GS_P <= Issuer_DER'Last
                  and then Issuer_DER (GS_P) = GN_DIR_NAME
               then
                  declare
                     DN_LenC : N32;
                     DN_OKC  : Boolean := True;
                     DN_PC   : N32 := GS_P + 1;
                  begin
                     if DN_PC > Issuer_DER'Last then
                        return Excluded;
                     end if;
                     Parse_Length (Issuer_DER, DN_PC, DN_LenC, DN_OKC);
                     if not DN_OKC or else DN_LenC = 0
                        or else not Can_Read (Issuer_DER, DN_PC, DN_LenC)
                     then
                        return Excluded;
                     end if;
                     if DirName_Matches_Constraint
                          (DN_First, DN_Len, DN_PC, DN_LenC, Excluded)
                     then
                        return True;
                     end if;
                  end;
               end if;
               P := GS_P + GS_Len;
            end;
         end loop;
         return False;
      end Any_DirName_Constraint_Matches;

      function Has_DirName_Constraints (Subtrees : Span) return Boolean
      is (Walk_Subtrees_Has_Tag (Issuer_DER, Subtrees, GN_DIR_NAME))
      with Pre => Issuer_DER'First = 0 and Issuer_DER'Last < N32'Last;

      --  Check if subtrees contain unsupported constraint types
      --  (email, URI — we now handle dirName separately)
      --  Host-part rule shared by rfc822Name and URI constraints
      --  (RFC 5280 4.2.1.10): a constraint with a leading '.' names a
      --  domain and matches any host strictly below it; otherwise it
      --  names one host exactly. Case-insensitive (IA5String).
      function Host_In_Constraint
        (H_First : N32; H_Len : N32;      --  host in Cert_DER
         C_First : N32; C_Len : N32)      --  constraint in Issuer_DER
        return Boolean
      with Pre => Cert_DER'First = 0 and Cert_DER'Last < N32'Last
                  and Issuer_DER'First = 0 and Issuer_DER'Last < N32'Last
      is
      begin
         if H_Len = 0 or else C_Len = 0
           or else not Can_Read (Cert_DER, H_First, H_Len)
           or else not Can_Read (Issuer_DER, C_First, C_Len)
         then
            return False;
         end if;
         if Issuer_DER (C_First) = 16#2E# then          --  ".domain"
            if H_Len <= C_Len then
               return False;
            end if;
            declare
               Off : constant N32 := H_Len - C_Len;   --  host suffix start
            begin
               for I in N32 range 0 .. C_Len - 1 loop
                  pragma Loop_Invariant (I <= C_Len - 1);
                  if To_Lower (Cert_DER (H_First + Off + I))
                     /= To_Lower (Issuer_DER (C_First + I))
                  then
                     return False;
                  end if;
               end loop;
            end;
            return True;
         end if;
         if H_Len /= C_Len then
            return False;
         end if;
         for I in N32 range 0 .. C_Len - 1 loop
            pragma Loop_Invariant (I <= C_Len - 1);
            if To_Lower (Cert_DER (H_First + I)) /= To_Lower (Issuer_DER (C_First + I)) then
               return False;
            end if;
         end loop;
         return True;
      end Host_In_Constraint;

      --  rfc822Name: "local@host" against a constraint that is either a
      --  complete mailbox (contains '@', compared whole) or a host /
      --  domain applied to the mailbox's host part.
      function Email_In_Constraint
        (M_First    : N32; M_Len : N32;
         C_First    : N32; C_Len : N32;
         Fold_Local : Boolean := False) return Boolean
      with Pre => Cert_DER'First = 0 and Cert_DER'Last < N32'Last
                  and Issuer_DER'First = 0 and Issuer_DER'Last < N32'Last
      is
         At_Pos : N32 := 0;
         C_At_Pos : N32 := 0;
         C_At_Cnt : N32 := 0;
         M_At_Cnt : N32 := 0;
      begin
         if M_Len = 0 or else C_Len = 0
           or else not Can_Read (Cert_DER, M_First, M_Len)
           or else not Can_Read (Issuer_DER, C_First, C_Len)
         then
            return False;
         end if;
         for I in N32 range 0 .. C_Len - 1 loop
            pragma Loop_Invariant (I <= C_Len - 1);
            pragma Loop_Invariant (C_At_Pos < C_Len);
            pragma Loop_Invariant (C_At_Cnt <= I);
            if Issuer_DER (C_First + I) = 16#40# then
               C_At_Pos := I;
               C_At_Cnt := C_At_Cnt + 1;
            end if;
         end loop;
         for I in N32 range 0 .. M_Len - 1 loop
            pragma Loop_Invariant (I <= M_Len - 1);
            pragma Loop_Invariant (At_Pos < M_Len);
            pragma Loop_Invariant (M_At_Cnt <= I);
            if Cert_DER (M_First + I) = 16#40# then
               At_Pos := I;
               M_At_Cnt := M_At_Cnt + 1;
            end if;
         end loop;
         if M_At_Cnt /= 1 or else At_Pos = 0 or else At_Pos = M_Len - 1 then
            return False;
         end if;
         if C_At_Cnt > 0 then
            --  RFC 5280 §4.2.1.10 whole-mailbox constraint: domain-part is
            --  case-insensitive; local-part is folded when Fold_Local is True
            --  (Subject emailAddress per §4.2.1.10 and fail-closed exclusions).
            if C_At_Cnt /= 1 or else M_Len /= C_Len or else At_Pos /= C_At_Pos then
               return False;
            end if;
            for I in N32 range 0 .. At_Pos - 1 loop
               pragma Loop_Invariant (I <= At_Pos - 1);
               if Fold_Local then
                  if To_Lower (Cert_DER (M_First + I)) /= To_Lower (Issuer_DER (C_First + I)) then
                     return False;
                  end if;
               else
                  if Cert_DER (M_First + I) /= Issuer_DER (C_First + I) then
                     return False;
                  end if;
               end if;
            end loop;
            for I in N32 range At_Pos + 1 .. C_Len - 1 loop
               pragma Loop_Invariant (I <= C_Len - 1);
               if To_Lower (Cert_DER (M_First + I)) /= To_Lower (Issuer_DER (C_First + I)) then
                  return False;
               end if;
            end loop;
            return True;
         end if;
         return Host_In_Constraint
           (M_First + At_Pos + 1, M_Len - At_Pos - 1, C_First, C_Len);
      end Email_In_Constraint;

      --  Unified RFC 3986 + RFC 5280 §4.2.1.10 URI authority/host extractor
      --  shared by both URI_In_Constraint and Is_Valid_URI_For_NC.
      --  Requires ALPHA *(ALPHA/DIGIT/'+'/'-'/'.') "://", forbids backslash
      --  ('\') in authority (X509-R6-M2), allows at most one '@' with strict
      --  RFC 3986 userinfo charset, rejects IP literals and leading/trailing/
      --  empty dots, requires strict DNS host chars and numeric-only port.
      procedure Extract_URI_Host
        (U_First : in     N32;
         U_Len   : in     N32;
         H_First :    out N32;
         H_Len   :    out N32;
         OK      :    out Boolean)
      with Pre  => Cert_DER'First = 0 and Cert_DER'Last < N32'Last,
           Post => (if OK then H_Len > 0 and then Can_Read (Cert_DER, H_First, H_Len))
      is
         Colon_Pos : N32 := 0;
         Found_Col : Boolean := False;
      begin
         H_First := 0;
         H_Len   := 0;
         OK      := False;
         if U_Len < 5
           or else U_Len > N32 (Natural'Last)
           or else not Can_Read (Cert_DER, U_First, U_Len)
         then
            return;
         end if;
         --  First character of scheme MUST be ASCII ALPHA.
         declare
            C0 : constant Byte := Cert_DER (U_First);
         begin
            if not (C0 in 16#41# .. 16#5A# | 16#61# .. 16#7A#) then
               return;
            end if;
         end;
         --  Find ':' ending scheme; every preceding char must be a valid scheme char.
         for I in N32 range 1 .. U_Len - 1 loop
            pragma Loop_Invariant (I < U_Len);
            declare
               Ch : constant Byte := Cert_DER (U_First + I);
            begin
               if Ch = 16#3A# then
                  Colon_Pos := I;
                  Found_Col := True;
                  exit;
               elsif not (Ch in 16#41# .. 16#5A# | 16#61# .. 16#7A#
                              | 16#30# .. 16#39# | 16#2B# | 16#2D# | 16#2E#)
               then
                  return;
               end if;
            end;
         end loop;
         if not Found_Col or else Colon_Pos + 3 >= U_Len then
            return;
         end if;
         --  Must have "://" immediately after scheme.
         if Cert_DER (U_First + Colon_Pos + 1) /= 16#2F#
           or else Cert_DER (U_First + Colon_Pos + 2) /= 16#2F#
         then
            return;
         end if;
         declare
            UL       : constant Natural := Natural (U_Len);
            AS       : constant Natural := Natural (Colon_Pos + 3);
            A_End    : Natural := UL;
            H_Off    : Natural := AS;
            At_Count : Natural := 0;
            H_End    : Natural;
         begin
            for I in AS .. UL - 1 loop
               pragma Loop_Invariant (A_End = UL or else A_End < I);
               pragma Loop_Invariant (A_End >= AS);
               if A_End = UL
                 and then Cert_DER (U_First + N32 (I)) in 16#2F# | 16#3F# | 16#23#
               then
                  A_End := I;
               end if;
            end loop;
            --  Forbid backslash ('\') and control/whitespace anywhere in authority;
            --  allow at most one '@' separating userinfo from host.
            for I in AS .. A_End - 1 loop
               pragma Loop_Invariant (H_Off >= AS and H_Off <= A_End);
               pragma Loop_Invariant (At_Count <= I - AS);
               declare
                  Ch : constant Byte := Cert_DER (U_First + N32 (I));
               begin
                  if Ch = 16#5C# or else Ch <= 16#20# or else Ch >= 16#7F# then
                     return;
                  end if;
                  if Ch = 16#40# then
                     At_Count := At_Count + 1;
                     if At_Count > 1 then
                        return;
                     end if;
                     H_Off := I + 1;
                  end if;
               end;
            end loop;
            --  If userinfo is present, validate RFC 3986 userinfo charset
            --  (unreserved / pct-encoded / sub-delims / ':').
            if At_Count = 1 then
               for I in AS .. H_Off - 2 loop
                  declare
                     Ch : constant Byte := Cert_DER (U_First + N32 (I));
                  begin
                     if not (Ch in 16#41# .. 16#5A# | 16#61# .. 16#7A#
                                 | 16#30# .. 16#39#
                                 | 16#2D# | 16#2E# | 16#5F# | 16#7E#
                                 | 16#21# | 16#24# | 16#25# | 16#26#
                                 | 16#27# | 16#28# | 16#29# | 16#2A#
                                 | 16#2B# | 16#2C# | 16#3A# | 16#3B# | 16#3D#)
                     then
                        return;
                     end if;
                  end;
               end loop;
            end if;
            if H_Off >= A_End then
               return;
            end if;
            --  Reject bracketed IP literals (RFC 5280 §4.2.1.10 DNS-host only).
            if Cert_DER (U_First + N32 (H_Off)) = 16#5B# then
               return;
            end if;
            H_End := A_End;
            for I in H_Off .. A_End - 1 loop
               pragma Loop_Invariant (H_End = A_End or else H_End < I);
               pragma Loop_Invariant (H_End >= H_Off);
               if H_End = A_End and then Cert_DER (U_First + N32 (I)) = 16#3A# then
                  H_End := I;
               end if;
            end loop;
            if H_End <= H_Off then
               return;
            end if;
            --  If ':port' is present, port must be non-empty ASCII digits only.
            if H_End < A_End then
               if H_End + 1 >= A_End then
                  return;
               end if;
               for I in H_End + 1 .. A_End - 1 loop
                  if Cert_DER (U_First + N32 (I)) not in 16#30# .. 16#39# then
                     return;
                  end if;
               end loop;
            end if;
            --  Strict DNS host: no leading/trailing '.', no "..", DNS chars only.
            if Cert_DER (U_First + N32 (H_Off)) = 16#2E#
              or else Cert_DER (U_First + N32 (H_End - 1)) = 16#2E#
            then
               return;
            end if;
            for I in H_Off .. H_End - 1 loop
               declare
                  Ch : constant Byte := Cert_DER (U_First + N32 (I));
               begin
                  if not (Ch in 16#41# .. 16#5A# | 16#61# .. 16#7A#
                              | 16#30# .. 16#39# | 16#2D# | 16#2E#)
                  then
                     return;
                  end if;
                  if Ch = 16#2E# and then I > H_Off
                    and then Cert_DER (U_First + N32 (I - 1)) = 16#2E#
                  then
                     return;
                  end if;
               end;
            end loop;
            H_First := U_First + N32 (H_Off);
            H_Len   := N32 (H_End - H_Off);
            OK      := True;
         end;
      end Extract_URI_Host;

      --  URI: the constraint applies to the DNS host of the authority part.
      function URI_In_Constraint
        (U_First : N32; U_Len : N32;
         C_First : N32; C_Len : N32) return Boolean
      with Pre => Cert_DER'First = 0 and Cert_DER'Last < N32'Last
                  and Issuer_DER'First = 0 and Issuer_DER'Last < N32'Last
      is
         H_First, H_Len : N32;
         OK             : Boolean;
      begin
         if C_Len = 0 then
            return False;
         end if;
         Extract_URI_Host (U_First, U_Len, H_First, H_Len, OK);
         if not OK then
            return False;
         end if;
         return Host_In_Constraint (H_First, H_Len, C_First, C_Len);
      end URI_In_Constraint;

      type IA5_Form is (Form_Email, Form_URI);

      function Is_Valid_URI_For_NC
        (U_First : N32; U_Len : N32) return Boolean
      with Pre => Cert_DER'First = 0 and Cert_DER'Last < N32'Last
      is
         H_First, H_Len : N32;
         OK             : Boolean;
      begin
         Extract_URI_Host (U_First, U_Len, H_First, H_Len, OK);
         return OK;
      end Is_Valid_URI_For_NC;

      --  RFC 5280 §4.2.1.10 rfc822Name check: strict printable ASCII (no NUL,
      --  controls, whitespace, angle brackets, comments, quotes, backslash),
      --  exactly one '@', non-empty local-part, and strict DNS LDH domain
      --  without leading/trailing '.' or '..'.
      function Is_Valid_Email_For_NC
        (M_First : N32; M_Len : N32) return Boolean
      with Pre => Cert_DER'First = 0 and Cert_DER'Last < N32'Last
      is
         At_Pos   : N32 := 0;
         At_Count : N32 := 0;
      begin
         if M_Len < 3 or else not Can_Read (Cert_DER, M_First, M_Len) then
            return False;
         end if;
         for I in N32 range 0 .. M_Len - 1 loop
            pragma Loop_Invariant (I < M_Len);
            pragma Loop_Invariant (At_Pos < M_Len);
            pragma Loop_Invariant (At_Count <= I);
            declare
               Ch : constant Byte := Cert_DER (M_First + I);
            begin
               if Ch <= 16#20# or else Ch >= 16#7F#
                 or else Ch in 16#22# | 16#28# | 16#29#
                             | 16#2C# | 16#3B# | 16#3C# | 16#3E# | 16#5C#
               then
                  return False;
               end if;
               if Ch = 16#40# then
                  At_Pos := I;
                  At_Count := At_Count + 1;
               end if;
            end;
         end loop;
         if At_Count /= 1 or else At_Pos = 0 or else At_Pos >= M_Len - 1 then
            return False;
         end if;
         if Cert_DER (M_First + At_Pos + 1) = 16#2E#
           or else Cert_DER (M_First + M_Len - 1) = 16#2E#
         then
            return False;
         end if;
         for I in N32 range At_Pos + 1 .. M_Len - 1 loop
            pragma Loop_Invariant (I > At_Pos and I < M_Len);
            declare
               Ch : constant Byte := Cert_DER (M_First + I);
            begin
               if not (Ch in 16#41# .. 16#5A# | 16#61# .. 16#7A#
                           | 16#30# .. 16#39# | 16#2D# | 16#2E#)
               then
                  return False;
               end if;
               if Ch = 16#2E# and then I > At_Pos + 1
                 and then Cert_DER (M_First + I - 1) = 16#2E#
               then
                  return False;
               end if;
            end;
         end loop;
         return True;
      end Is_Valid_Email_For_NC;

      function Is_Well_Formed_IA5_Name
        (Form : IA5_Form; N_First : N32; N_Len : N32) return Boolean
      is (if Form = Form_Email
          then Is_Valid_Email_For_NC (N_First, N_Len)
          else Is_Valid_URI_For_NC (N_First, N_Len))
      with Pre => Cert_DER'First = 0 and Cert_DER'Last < N32'Last;

      --  Does any GeneralSubtree of the given IA5 form in Subtrees match
      --  the name at (N_First, N_Len) in Cert_DER?
      function Any_IA5_Constraint_Matches
        (Subtrees   : Span;
         Form       : IA5_Form;
         N_First    : N32;
         N_Len      : N32;
         Fold_Local : Boolean := False) return Boolean
      with Pre => Issuer_DER'First = 0 and Issuer_DER'Last < N32'Last
                  and Cert_DER'First = 0 and Cert_DER'Last < N32'Last
      is
         Tag   : constant Byte := (if Form = Form_Email then GN_RFC822_NAME else GN_URI);
         P     : N32;
         S_End : N32;
      begin
         if not Subtrees.Present then
            return False;
         end if;
         P := Subtrees.First;
         S_End := Subtrees.Last + 1;
         while P < S_End and then P <= Issuer_DER'Last loop
            pragma Loop_Invariant (P >= Issuer_DER'First and P < S_End);
            pragma Loop_Variant (Decreases => S_End - P);
            if Issuer_DER (P) /= TAG_SEQUENCE then
               exit;
            end if;
            declare
               GS_Len : N32;
               GS_OK  : Boolean := True;
               GS_P   : N32 := P + 1;
            begin
               if GS_P > Issuer_DER'Last then exit; end if;
               Parse_Length (Issuer_DER, GS_P, GS_Len, GS_OK);
               if not GS_OK or else not Can_Read (Issuer_DER, GS_P, GS_Len) then
                  exit;
               end if;
               if GS_P + GS_Len <= P then exit; end if;
               if GS_P <= Issuer_DER'Last and then Issuer_DER (GS_P) = Tag then
                  declare
                     C_Len : N32;
                     C_OK  : Boolean := True;
                     C_P   : N32 := GS_P + 1;
                  begin
                     if C_P <= Issuer_DER'Last then
                        Parse_Length (Issuer_DER, C_P, C_Len, C_OK);
                        if C_OK and then C_Len > 0
                          and then Can_Read (Issuer_DER, C_P, C_Len)
                        then
                           if (Form = Form_Email
                               and then Email_In_Constraint
                                 (N_First, N_Len, C_P, C_Len, Fold_Local => Fold_Local))
                             or else (Form = Form_URI
                                      and then URI_In_Constraint (N_First, N_Len, C_P, C_Len))
                           then
                              return True;
                           end if;
                        end if;
                     end if;
                  end;
               end if;
               P := GS_P + GS_Len;
            end;
         end loop;
         return False;
      end Any_IA5_Constraint_Matches;

      function Has_Email_Constraints (Subtrees : Span) return Boolean
      is (Walk_Subtrees_Has_Tag (Issuer_DER, Subtrees, GN_RFC822_NAME))
      with Pre => Issuer_DER'First = 0 and Issuer_DER'Last < N32'Last;

      function Has_URI_Constraints (Subtrees : Span) return Boolean
      is (Walk_Subtrees_Has_Tag (Issuer_DER, Subtrees, GN_URI))
      with Pre => Issuer_DER'First = 0 and Issuer_DER'Last < N32'Last;

      --  One name of an IA5 form against both subtree lists.
      --  X509-H5 proof obligation: whenever any URI or rfc822Name constraint
      --  (permitted OR excluded) applies, a malformed/hostless/trailing-dot
      --  name MUST fail closed (never return True).
      function IA5_Name_Allowed
        (Form       : IA5_Form;
         N_First    : N32;
         N_Len      : N32;
         Fold_Local : Boolean := False) return Boolean
      with Pre  => Issuer_DER'First = 0 and Issuer_DER'Last < N32'Last
                   and Cert_DER'First = 0 and Cert_DER'Last < N32'Last,
           Post => (if IA5_Name_Allowed'Result
                      and then ((Issuer.S_Excluded_Subtrees.Present
                                 and then (if Form = Form_Email
                                           then Has_Email_Constraints (Issuer.S_Excluded_Subtrees)
                                           else Has_URI_Constraints (Issuer.S_Excluded_Subtrees)))
                                or else
                                (Issuer.S_Permitted_Subtrees.Present
                                 and then (if Form = Form_Email
                                           then Has_Email_Constraints (Issuer.S_Permitted_Subtrees)
                                           else Has_URI_Constraints (Issuer.S_Permitted_Subtrees))))
                    then Is_Well_Formed_IA5_Name (Form, N_First, N_Len))
      is
         Has_Excl : constant Boolean :=
           Issuer.S_Excluded_Subtrees.Present
           and then (if Form = Form_Email
                     then Has_Email_Constraints (Issuer.S_Excluded_Subtrees)
                     else Has_URI_Constraints (Issuer.S_Excluded_Subtrees));
         Has_Perm : constant Boolean :=
           Issuer.S_Permitted_Subtrees.Present
           and then (if Form = Form_Email
                     then Has_Email_Constraints (Issuer.S_Permitted_Subtrees)
                     else Has_URI_Constraints (Issuer.S_Permitted_Subtrees));
      begin
         if not Has_Excl and then not Has_Perm then
            return True;
         end if;
         --  X509-H5: fail closed on unparseable/hostless/trailing-dot/IPv6
         --  URI or malformed rfc822Name whenever any constraint applies.
         if not Is_Well_Formed_IA5_Name (Form, N_First, N_Len) then
            return False;
         end if;
         if Has_Excl
           and then Any_IA5_Constraint_Matches
                      (Issuer.S_Excluded_Subtrees, Form, N_First, N_Len,
                       Fold_Local => True)
         then
            return False;
         end if;
         if Has_Perm
           and then not Any_IA5_Constraint_Matches
                          (Issuer.S_Permitted_Subtrees, Form, N_First, N_Len,
                           Fold_Local => Fold_Local)
         then
            return False;
         end if;
         return True;
      end IA5_Name_Allowed;

      --  RFC 5280 4.2.1.10: when the certificate has no rfc822Name SAN,
      --  rfc822Name constraints apply to any emailAddress attribute
      --  (1.2.840.113549.1.9.1) in the subject.
      EMAIL_OID : constant Byte_Seq (0 .. 8) :=
        (16#2A#, 16#86#, 16#48#, 16#86#, 16#F7#, 16#0D#, 16#01#, 16#09#, 16#01#);

      function Subject_Emails_Allowed (Check_Permitted : Boolean) return Boolean
      with Pre => Issuer_DER'First = 0 and Issuer_DER'Last < N32'Last
                  and Cert_DER'First = 0 and Cert_DER'Last < N32'Last
      is
         Subj : constant Span := Cert.S_Subject_Raw;
         SL   : constant N32 := Span_Length (Subj);
      begin
         if not Subj.Present or else SL = 0
           or else not Can_Read (Cert_DER, Subj.First, SL)
         then
            return True;
         end if;
         declare
            P     : N32 := Subj.First;
            E     : constant N32 := Subj.First + SL;
            Fuel  : N32 := SL;
            OID_S, OID_L, VS, VL, SE : N32;
            VT    : Byte;
            MV, OK : Boolean;
         begin
            while P < E loop
               pragma Loop_Variant (Decreases => Fuel);
               pragma Loop_Invariant (P >= Cert_DER'First);
               declare
                  Old_P : constant N32 := P;
               begin
                  pragma Warnings (Off, """SE"" is set by ""Next_ATV"" but not used");
                  Next_ATV (Cert_DER, P, E, OID_S, OID_L, VT, VS, VL, SE, MV, OK);
                  pragma Warnings (On, """SE"" is set by ""Next_ATV"" but not used");
                  if not OK or else P <= Old_P then
                     return False;
                  end if;
               end;
               if Fuel = 0 then
                  return False;
               end if;
               Fuel := Fuel - 1;
               --  Fail closed on multi-valued RDNs when rfc822Name constraints apply
               if MV then
                  return False;
               end if;
               if OID_L = EMAIL_OID'Length
                 and then Can_Read (Cert_DER, OID_S, OID_L)
                 and then OID_L - 1 <= Cert_DER'Last - OID_S
               then
                  declare
                     Same : Boolean := True;
                  begin
                     for I in N32 range 0 .. OID_L - 1 loop
                        pragma Loop_Invariant (I <= OID_L - 1);
                        if I > Cert_DER'Last - OID_S
                          or else Cert_DER (OID_S + I) /= EMAIL_OID (I)
                        then
                           Same := False;
                        end if;
                     end loop;
                     if Same then
                        --  RFC 5280 / RFC 2985: PKCS#9 emailAddress MUST be
                        --  IA5String (0x16); reject BMPString/UniversalString
                        --  tag smuggling fail-closed (X509-R7-H1).
                        if VT /= 16#16#
                          or else VL = 0
                          or else not Can_Read (Cert_DER, VS, VL)
                        then
                           return False;
                        end if;
                        if Check_Permitted then
                           if not IA5_Name_Allowed
                             (Form_Email, VS, VL, Fold_Local => True)
                           then
                              return False;
                           end if;
                        else
                           if not Is_Valid_Email_For_NC (VS, VL)
                             or else Any_IA5_Constraint_Matches
                               (Issuer.S_Excluded_Subtrees, Form_Email, VS, VL,
                                Fold_Local => True)
                           then
                              return False;
                           end if;
                        end if;
                     end if;
                  end;
               end if;
            end loop;
         end;
         return True;
      end Subject_Emails_Allowed;

      Max_NC_Work : constant := 100_000;

      function NC_Work_Estimate return N32 is
         NC_Size   : N32 := 0;
         Name_Size : N32;
      begin
         if Issuer.S_Permitted_Subtrees.Present then
            NC_Size := NC_Size + Span_Length (Issuer.S_Permitted_Subtrees);
         end if;
         if Issuer.S_Excluded_Subtrees.Present then
            NC_Size := NC_Size + Span_Length (Issuer.S_Excluded_Subtrees);
         end if;
         Name_Size := N32 (Cert.SAN_Num) + N32 (Cert.IP_SAN_Num);
         if Cert.SAN_Ext_Value.Present then
            Name_Size := Name_Size + Span_Length (Cert.SAN_Ext_Value);
         end if;
         --  Saturating multiply
         if NC_Size > 0 and then Name_Size > Max_NC_Work / NC_Size then
            return Max_NC_Work + 1;
         end if;
         return NC_Size * Name_Size;
      end NC_Work_Estimate;

   begin  --  Satisfies_Name_Constraints
      Lemma_Name_Constraints_Vetted (Issuer_DER, Issuer);

      --  X509-H1: fail closed if the issuer has a malformed or empty
      --  NameConstraints extension (never treat a broken NC as unconstrained).
      if Issuer.Has_Name_Constraints
        and then (Issuer.Bad_Ext_Content
                  or else Issuer.Bad_DER
                  or else (not Issuer.S_Permitted_Subtrees.Present
                           and then not Issuer.S_Excluded_Subtrees.Present))
      then
         return False;
      end if;

      --  If issuer has no name constraints, everything is allowed
      if not Issuer.S_Permitted_Subtrees.Present
         and not Issuer.S_Excluded_Subtrees.Present
      then
         return True;
      end if;

      --  DoS mitigation: reject pathologically large NC × name products
      if NC_Work_Estimate > Max_NC_Work then
         return False;
      end if;

      --  RFC 5280 §4.2.1.10: if the cert has otherName SANs and
      --  the NC has otherName constraints, conservatively reject
      --  (we can't match otherName values).
      if Cert.SAN_Has_Other_Name then
         if (Issuer.S_Excluded_Subtrees.Present
               and then Has_Tag_In_Subtrees
                 (Issuer.S_Excluded_Subtrees, GN_OTHER_NAME))
            or (Issuer.S_Permitted_Subtrees.Present
                  and then Has_Tag_In_Subtrees
                    (Issuer.S_Permitted_Subtrees, GN_OTHER_NAME))
         then
            return False;
         end if;
      end if;

      --  Validate-once invariant (from Pre => Name_Constraints_Vetted):
      --  X509.Parse already proved both subtree spans are in range and pass
      --  Valid_General_Subtrees when Has_Name_Constraints holds without
      --  Bad_Ext_Content/Bad_DER; no redundant runtime re-walk needed.
      pragma Assert (NC_Subtrees_Valid (Issuer_DER, Issuer));

      --  Check EVERY Subject CN attribute against DNS constraints when no
      --  DNS/IP SANs exist (walk S_Subject_Raw so duplicate CNs cannot shadow
      --  an excluded or unpermitted CN: X509-R7-M2).
      if Cert.SAN_Num = 0 and then Cert.IP_SAN_Num = 0 then
         declare
            function Check_Single_CN (CN_Span : Span) return Boolean
            with Pre => Issuer_DER'First = 0 and Issuer_DER'Last < N32'Last
                        and Cert_DER'First = 0 and Cert_DER'Last < N32'Last
            is
            begin
               if not CN_Span.Present or else CN_Span.Last < CN_Span.First
                 or else CN_Span.Last > Cert_DER'Last
               then
                  return False;
               end if;
               if Issuer.S_Excluded_Subtrees.Present then
                  if Any_DNS_Constraint_Matches
                       (Issuer.S_Excluded_Subtrees, CN_Span,
                        Excluded => True)
                  then
                     return False;
                  end if;
                  --  X509-R6-M3: strip single trailing dot ("evil.com.") so FQDN
                  --  form in CN cannot evade an excluded dNSName constraint.
                  if CN_Span.Last > CN_Span.First
                    and then Cert_DER (CN_Span.Last) = 16#2E#
                  then
                     declare
                        CN_Trim : constant Span :=
                          (First   => CN_Span.First,
                           Last    => CN_Span.Last - 1,
                           Present => True);
                     begin
                        if Any_DNS_Constraint_Matches
                             (Issuer.S_Excluded_Subtrees, CN_Trim,
                              Excluded => True)
                        then
                           return False;
                        end if;
                     end;
                  end if;
               end if;
               if Issuer.S_Permitted_Subtrees.Present
                 and then Has_DNS_Constraints (Issuer.S_Permitted_Subtrees)
                 and then (not Is_CA (Cert) or else Force_Check_CN)
                 and then not Any_DNS_Constraint_Matches
                                (Issuer.S_Permitted_Subtrees, CN_Span,
                                 Excluded => False)
               then
                  return False;
               end if;
               return True;
            end Check_Single_CN;

            Has_Any_DNS_NC : constant Boolean :=
              (Issuer.S_Excluded_Subtrees.Present
                 and then Has_DNS_Constraints (Issuer.S_Excluded_Subtrees))
              or else
              (Issuer.S_Permitted_Subtrees.Present
                 and then Has_DNS_Constraints (Issuer.S_Permitted_Subtrees)
                 and then (not Is_CA (Cert) or else Force_Check_CN));
            Subj : constant Span := Cert.S_Subject_Raw;
         begin
            if Has_Any_DNS_NC then
               if Subj.Present and then Subj.Last >= Subj.First
                 and then Span_Length (Subj) > 0
                 and then Can_Read (Cert_DER, Subj.First, Span_Length (Subj))
               then
                  declare
                     P     : N32 := Subj.First;
                     E     : constant N32 := Subj.First + Span_Length (Subj);
                     Set_L, Set_E, Seq_L, Seq_E, OID_L, Val_L : N32;
                     L_OK  : Boolean;
                  begin
                     while P < E and then P <= Cert_DER'Last loop
                        pragma Loop_Variant (Decreases => E - P);
                        pragma Loop_Invariant (P >= Subj.First and P <= E);
                        if Cert_DER (P) /= TAG_SET then return False; end if;
                        P := P + 1;
                        if P > Cert_DER'Last then return False; end if;
                        L_OK := True;
                        Parse_Length (Cert_DER, P, Set_L, L_OK);
                        if not L_OK or else Set_L = 0
                          or else not Can_Read (Cert_DER, P, Set_L)
                          or else P + Set_L > E
                        then
                           return False;
                        end if;
                        Set_E := P + Set_L;
                        while P < Set_E and then P <= Cert_DER'Last loop
                           pragma Loop_Variant (Decreases => Set_E - P);
                           pragma Loop_Invariant (P >= Subj.First and P <= Set_E and Set_E <= E);
                           if Cert_DER (P) /= TAG_SEQUENCE then return False; end if;
                           P := P + 1;
                           if P > Cert_DER'Last then return False; end if;
                           L_OK := True;
                           Parse_Length (Cert_DER, P, Seq_L, L_OK);
                           if not L_OK or else Seq_L = 0
                             or else not Can_Read (Cert_DER, P, Seq_L)
                             or else P + Seq_L > Set_E
                           then
                              return False;
                           end if;
                           Seq_E := P + Seq_L;
                           if P >= Seq_E or else P > Cert_DER'Last
                             or else Cert_DER (P) /= TAG_OID
                           then
                              return False;
                           end if;
                           P := P + 1;
                           if P > Cert_DER'Last then return False; end if;
                           L_OK := True;
                           Parse_Length (Cert_DER, P, OID_L, L_OK);
                           if not L_OK or else OID_L = 0
                             or else not Can_Read (Cert_DER, P, OID_L)
                             or else P + OID_L >= Seq_E
                           then
                              return False;
                           end if;
                           declare
                              Is_CN : constant Boolean :=
                                OID_L = 3
                                and then Cert_DER (P) = 16#55#
                                and then Cert_DER (P + 1) = 16#04#
                                and then Cert_DER (P + 2) = 16#03#;
                           begin
                              P := P + OID_L;
                              if P >= Seq_E or else P > Cert_DER'Last then return False; end if;
                              P := P + 1;  --  value tag
                              if P > Cert_DER'Last then return False; end if;
                              L_OK := True;
                              Parse_Length (Cert_DER, P, Val_L, L_OK);
                              if not L_OK or else not Can_Read (Cert_DER, P, Val_L)
                                or else P + Val_L /= Seq_E
                              then
                                 return False;
                              end if;
                              if Is_CN and then Val_L > 0 then
                                 if not Check_Single_CN
                                   ((First => P, Last => P + Val_L - 1, Present => True))
                                 then
                                    return False;
                                 end if;
                              end if;
                           end;
                           P := Seq_E;
                        end loop;
                        P := Set_E;
                     end loop;
                  end;
               elsif Cert.S_Subject_CN.Present then
                  if not Check_Single_CN (Cert.S_Subject_CN) then
                     return False;
                  end if;
               end if;
            end if;
         end;
      end if;

      --  Check directoryName constraints against the subject DN itself
      --  (RFC 5280 6.1.3 (b)).
      declare
         Any_Dir : constant Boolean :=
           (Issuer.S_Excluded_Subtrees.Present
              and then Has_DirName_Constraints (Issuer.S_Excluded_Subtrees))
           or (Issuer.S_Permitted_Subtrees.Present
                 and then Has_DirName_Constraints (Issuer.S_Permitted_Subtrees));
         Subj    : constant Span := Cert.S_Subject_Raw;
      begin
         --  An EMPTY subject is legal under permitted directoryName
         --  subtrees (RFC 5280 4.2.1.10: the constraint then applies to
         --  the directoryName SANs, checked in the SAN walk); PKITS
         --  4.13.14 has exactly that shape and expects Valid.
         if Any_Dir and then Subj.Present and then Span_Length (Subj) > 0
           and then Can_Read (Cert_DER, Subj.First, Span_Length (Subj))
         then
            if Issuer.S_Excluded_Subtrees.Present
              and then Any_DirName_Constraint_Matches
                (Issuer.S_Excluded_Subtrees, Subj.First, Span_Length (Subj),
                 Excluded => True)
            then
               return False;
            end if;
            if Issuer.S_Permitted_Subtrees.Present
              and then Has_DirName_Constraints (Issuer.S_Permitted_Subtrees)
              and then not Any_DirName_Constraint_Matches
                (Issuer.S_Permitted_Subtrees, Subj.First, Span_Length (Subj),
                 Excluded => False)
            then
               return False;
            end if;
         end if;
      end;

      --  rfc822Name constraints: enforce BOTH permitted and excluded subtrees
      --  on Subject emailAddress attributes unconditionally (X509-R7-M1), even
      --  when the certificate also carries an rfc822Name SAN.
      if ((Issuer.S_Excluded_Subtrees.Present
             and then Has_Email_Constraints (Issuer.S_Excluded_Subtrees))
          or (Issuer.S_Permitted_Subtrees.Present
                and then Has_Email_Constraints (Issuer.S_Permitted_Subtrees)))
        and then not Subject_Emails_Allowed (Check_Permitted => True)
      then
         return False;
      end if;

      --  Complete, fail-closed pass over EVERY GeneralName in SAN_Ext_Value:
      --  enforces DNS (including > Max_SANs!), IP (including > Max_SANs!),
      --  dirName, rfc822Name, URI, and rejects unsupported constrained tags.
      if Cert.SAN_Ext_Value.Present then
         if Cert.SAN_Ext_Value.Last < Cert.SAN_Ext_Value.First
           or else Cert.SAN_Ext_Value.Last > Cert_DER'Last
           or else not Can_Read (Cert_DER, Cert.SAN_Ext_Value.First,
                                 Span_Length (Cert.SAN_Ext_Value))
         then
            return False;
         end if;
         declare
            Has_Perm_DNS : constant Boolean :=
              Issuer.S_Permitted_Subtrees.Present
              and then Has_DNS_Constraints (Issuer.S_Permitted_Subtrees);
            Has_Perm_IP  : constant Boolean :=
              Issuer.S_Permitted_Subtrees.Present
              and then Has_IP_Constraints (Issuer.S_Permitted_Subtrees);
            Has_Perm_Dir : constant Boolean :=
              Issuer.S_Permitted_Subtrees.Present
              and then Has_DirName_Constraints (Issuer.S_Permitted_Subtrees);
            SP           : N32 := Cert.SAN_Ext_Value.First;
            S_End        : constant N32 := Cert.SAN_Ext_Value.Last + 1;
         begin
            while SP < S_End and then SP <= Cert_DER'Last loop
               pragma Loop_Variant (Increases => SP);
               pragma Loop_Invariant (SP <= Cert_DER'Last);
               pragma Loop_Invariant (Cert_DER'Last < N32'Last);
               pragma Loop_Invariant (S_End <= Cert_DER'Last + 1);
               declare
                  ST     : constant Byte := Cert_DER (SP);
                  SL     : N32;
                  SL_OK  : Boolean := True;
                  SL_P   : N32 := SP + 1;
               begin
                  if SL_P > Cert_DER'Last then return False; end if;
                  Parse_Length (Cert_DER, SL_P, SL, SL_OK);
                  if not SL_OK or else SL = 0 then return False; end if;
                  if not Can_Read (Cert_DER, SL_P, SL) then return False; end if;
                  if SL_P + SL <= SP or else SL_P + SL > S_End then
                     return False;
                  end if;

                  if ST = GN_DNS_NAME then
                     declare
                        DNS_Span : constant Span :=
                          (First => SL_P, Last => SL_P + SL - 1, Present => True);
                     begin
                        if Issuer.S_Excluded_Subtrees.Present
                          and then Any_DNS_Constraint_Matches
                                     (Issuer.S_Excluded_Subtrees, DNS_Span,
                                      Excluded => True)
                        then
                           return False;
                        end if;
                        if Has_Perm_DNS
                          and then not Any_DNS_Constraint_Matches
                                         (Issuer.S_Permitted_Subtrees, DNS_Span,
                                          Excluded => False)
                        then
                           return False;
                        end if;
                     end;
                  elsif ST = GN_IP_ADDRESS then
                     declare
                        IP_Span : constant Span :=
                          (First => SL_P, Last => SL_P + SL - 1, Present => True);
                     begin
                        if Issuer.S_Excluded_Subtrees.Present
                          and then Any_IP_Constraint_Matches
                                     (Issuer.S_Excluded_Subtrees, IP_Span)
                        then
                           return False;
                        end if;
                        if Has_Perm_IP
                          and then not Any_IP_Constraint_Matches
                                         (Issuer.S_Permitted_Subtrees, IP_Span)
                        then
                           return False;
                        end if;
                     end;
                  elsif ST = GN_DIR_NAME then
                     declare
                        CF, CL : N32;
                        C_OK   : Boolean;
                     begin
                        Name_Content (Cert_DER, SL_P, SL, CF, CL, C_OK);
                        if not C_OK then
                           return False;
                        end if;
                        if Issuer.S_Excluded_Subtrees.Present
                           and then Any_DirName_Constraint_Matches
                             (Issuer.S_Excluded_Subtrees, CF, CL,
                              Excluded => True)
                        then
                           return False;
                        end if;
                        if Has_Perm_Dir
                           and then not Any_DirName_Constraint_Matches
                             (Issuer.S_Permitted_Subtrees, CF, CL,
                              Excluded => False)
                        then
                           return False;
                        end if;
                     end;
                  elsif ST = GN_RFC822_NAME then
                     if not IA5_Name_Allowed (Form_Email, SL_P, SL) then
                        return False;
                     end if;
                  elsif ST = GN_URI then
                     if not IA5_Name_Allowed (Form_URI, SL_P, SL) then
                        return False;
                     end if;
                  elsif ST in GN_OTHER_NAME | GN_X400_ADDRESS
                            | GN_EDI_NAME | GN_REGISTERED_ID
                  then
                     --  Unsupported GeneralName form: fail closed if issuer
                     --  constrains that form in either subtree list.
                     if (Issuer.S_Excluded_Subtrees.Present
                           and then Has_Tag_In_Subtrees
                                      (Issuer.S_Excluded_Subtrees, ST))
                       or else
                        (Issuer.S_Permitted_Subtrees.Present
                           and then Has_Tag_In_Subtrees
                                      (Issuer.S_Permitted_Subtrees, ST))
                     then
                        return False;
                     end if;
                  end if;
                  SP := SL_P + SL;
               end;
            end loop;
            if SP /= S_End then
               return False;
            end if;
         end;
      end if;
      return True;
   end Satisfies_Name_Constraints;

end X509.Names;

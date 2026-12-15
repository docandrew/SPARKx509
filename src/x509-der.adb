package body X509.DER with
   SPARK_Mode => On
is

   function Make_Span
     (DER : Byte_Seq; First, Len : N32) return Span
   is
   begin
      pragma Assert (First <= DER'Last);
      pragma Assert (Len - 1 <= DER'Last - First);
      return (First => First, Last => First + Len - 1, Present => True);
   end Make_Span;

   function Is_Canonical_DER_OID
     (DER : Byte_Seq; Start, Len : N32) return Boolean
   is
      At_Subid_Start : Boolean := True;
   begin
      if Len = 0 or else not Can_Read (DER, Start, Len) then
         return False;
      end if;
      --  Final octet must terminate the last base-128 subidentifier (MSB = 0).
      if DER (Start + Len - 1) >= 16#80# then
         return False;
      end if;
      for I in N32 range 0 .. Len - 1 loop
         pragma Loop_Invariant (Start + I <= DER'Last);
         declare
            B : constant Byte := DER (Start + I);
         begin
            --  X.690 8.19.2: leading 0x80 on any subidentifier is non-minimal.
            if At_Subid_Start and then B = 16#80# then
               return False;
            end if;
            At_Subid_Start := (B < 16#80#);
         end;
      end loop;
      return True;
   end Is_Canonical_DER_OID;

   ----------------------------------------------------------------------------
   --  DER length and structure parsing
   ----------------------------------------------------------------------------

   procedure Parse_Length
     (DER : in     Byte_Seq;
      Pos : in out N32;
      Len :    out N32;
      OK  : in out Boolean)
   is
      B : Byte;
   begin
      B := DER (Pos);
      Pos := Pos + 1;

      if B <= 16#7F# then
         --  Short form
         Len := N32 (B);
      elsif B = 16#81# then
         --  Long form, 1 byte (DER requires Len >= 128)
         if Pos > DER'Last then OK := False; Len := 0; return; end if;
         Len := N32 (DER (Pos));
         Pos := Pos + 1;
         if Len < 128 then OK := False; Len := 0; return; end if;
      elsif B = 16#82# then
         --  Long form, 2 bytes (DER requires Len >= 256)
         if not Can_Read (DER, Pos, 2) then OK := False; Len := 0; return; end if;
         Len := N32 (DER (Pos)) * 256 + N32 (DER (Pos + 1));
         Pos := Pos + 2;
         if Len < 256 then OK := False; Len := 0; return; end if;
      elsif B = 16#83# then
         --  Long form, 3 bytes (DER requires Len >= 65536)
         if not Can_Read (DER, Pos, 3) then OK := False; Len := 0; return; end if;
         Len := N32 (DER (Pos)) * 65536 + N32 (DER (Pos + 1)) * 256 +
                N32 (DER (Pos + 2));
         Pos := Pos + 3;
         if Len < 65536 then OK := False; Len := 0; return; end if;
      else
         --  4+ byte lengths, indefinite form, or 0x80 — not valid DER
         OK := False;
         Len := 0;
      end if;
   end Parse_Length;

   procedure Parse_Sequence
     (DER : in     Byte_Seq;
      Pos : in out N32;
      Len :    out N32;
      OK  : in out Boolean)
   is
   begin
      if DER (Pos) /= TAG_SEQUENCE then
         OK := False; Len := 0; return;
      end if;
      Pos := Pos + 1;
      if Pos > DER'Last then OK := False; Len := 0; return; end if;
      Parse_Length (DER, Pos, Len, OK);
   end Parse_Sequence;

   procedure Parse_Explicit_Tag
     (DER      : in     Byte_Seq;
      Pos      : in out N32;
      Expected : in     Byte;
      Len      :    out N32;
      Found    :    out Boolean;
      OK       : in out Boolean)
   is
   begin
      if DER (Pos) = Expected then
         Found := True;
         Pos := Pos + 1;
         if Pos > DER'Last then OK := False; Len := 0; return; end if;
         Parse_Length (DER, Pos, Len, OK);
      else
         Found := False;
         Len := 0;
      end if;
   end Parse_Explicit_Tag;

   procedure Skip
     (DER : in     Byte_Seq;
      Pos : in out N32;
      Len : in     N32;
      OK  : in out Boolean)
   is
   begin
      if Len > 0 and then not Can_Read (DER, Pos, Len) then
         OK := False;
      elsif Len > 0 then
         Pos := Pos + Len;
      end if;
   end Skip;

   procedure Skip_TLV
     (DER : in     Byte_Seq;
      Pos : in out N32;
      OK  : in out Boolean)
   is
      Len : N32;
   begin
      --  Reject high-tag-number form (low 5 bits all 1): not used in X.509
      --  and multi-byte tags would otherwise mis-parse the next octet as length.
      if (DER (Pos) and 16#1F#) = 16#1F# then
         OK := False; return;
      end if;
      Pos := Pos + 1;
      if Pos > DER'Last then OK := False; return; end if;
      Parse_Length (DER, Pos, Len, OK);
      if OK then Skip (DER, Pos, Len, OK); end if;
   end Skip_TLV;

   ----------------------------------------------------------------------------
   --  Byte copying
   ----------------------------------------------------------------------------

   procedure Copy_Bytes
     (DER    : in     Byte_Seq;
      Start  : in     N32;
      Len    : in     N32;
      Buf    :    out Byte_Seq;
      Copied :    out N32)
   is
      Max : constant N32 := N32'Min (Len, N32 (Buf'Length));
   begin
      Buf := (others => 0);
      Copied := 0;
      if Max = 0 or else not Can_Read (DER, Start, Max) then
         return;
      end if;
      for I in N32 range 0 .. Max - 1 loop
         Buf (I) := DER (Start + I);
      end loop;
      Copied := Max;
   end Copy_Bytes;

   ----------------------------------------------------------------------------
   --  OID matching
   ----------------------------------------------------------------------------

   function OID_Match
     (DER    : Byte_Seq;
      Start  : N32;
      Len    : N32;
      Target : Byte_Seq) return Boolean
   is
   begin
      if Len /= N32 (Target'Length) then
         return False;
      end if;
      if Len = 0 then
         return True;
      end if;
      if not Can_Read (DER, Start, Len) then
         return False;
      end if;
      for I in N32 range 0 .. Len - 1 loop
         pragma Loop_Invariant (Start + I <= DER'Last);
         pragma Loop_Invariant (Target'First + I <= Target'Last);
         if DER (Start + I) /= Target (Target'First + I) then
            return False;
         end if;
      end loop;
      return True;
   end OID_Match;

   function OID_Prefix_Match
     (DER    : Byte_Seq;
      Start  : N32;
      Len    : N32;
      Prefix : Byte_Seq) return Boolean
   is
      PLen : constant N32 := N32 (Prefix'Length);
   begin
      if Len < PLen then
         return False;
      end if;
      if PLen = 0 then
         return True;
      end if;
      if not Can_Read (DER, Start, PLen) then
         return False;
      end if;
      for I in N32 range 0 .. PLen - 1 loop
         pragma Loop_Invariant (Start + I <= DER'Last);
         pragma Loop_Invariant (Prefix'First + I <= Prefix'Last);
         if DER (Start + I) /= Prefix (Prefix'First + I) then
            return False;
         end if;
      end loop;
      return True;
   end OID_Prefix_Match;

   procedure Parse_Algorithm_OID
     (DER  : in     Byte_Seq;
      Pos  : in out N32;
      Algo :    out Algorithm_ID;
      OK   : in out Boolean)
   is
      Len   : N32;
      Start : N32;
   begin
      Algo := Algo_Unknown;
      if DER (Pos) /= TAG_OID then OK := False; return; end if;
      Pos := Pos + 1;
      if Pos > DER'Last then OK := False; return; end if;
      Parse_Length (DER, Pos, Len, OK);
      if not OK then return; end if;
      Start := Pos;

      if OID_Match (DER, Start, Len, OID_SHA1_RSA) then
         Algo := Algo_RSA_PKCS1_SHA1;
      elsif OID_Match (DER, Start, Len, OID_SHA256_RSA) then
         Algo := Algo_RSA_PKCS1_SHA256;
      elsif OID_Match (DER, Start, Len, OID_SHA384_RSA) then
         Algo := Algo_RSA_PKCS1_SHA384;
      elsif OID_Match (DER, Start, Len, OID_SHA512_RSA) then
         Algo := Algo_RSA_PKCS1_SHA512;
      elsif OID_Match (DER, Start, Len, OID_RSA_PSS) then
         Algo := Algo_RSA_PSS;
      elsif OID_Match (DER, Start, Len, OID_ECDSA_SHA256) then
         Algo := Algo_ECDSA_P256_SHA256;
      elsif OID_Match (DER, Start, Len, OID_ECDSA_SHA384) then
         Algo := Algo_ECDSA_P384_SHA384;
      elsif OID_Match (DER, Start, Len, OID_Ed25519) then
         Algo := Algo_Ed25519;
      elsif OID_Match (DER, Start, Len, OID_ML_DSA_44) then
         Algo := Algo_ML_DSA_44;
      elsif OID_Match (DER, Start, Len, OID_ML_DSA_65) then
         Algo := Algo_ML_DSA_65;
      elsif OID_Match (DER, Start, Len, OID_ML_DSA_87) then
         Algo := Algo_ML_DSA_87;
      elsif OID_Match (DER, Start, Len, OID_RSA) then
         Algo := Algo_RSA;
      elsif OID_Match (DER, Start, Len, OID_P256) then
         Algo := Algo_EC_P256;
      elsif OID_Match (DER, Start, Len, OID_P384) then
         Algo := Algo_EC_P384;
      elsif OID_Match (DER, Start, Len, OID_EC) then
         Algo := Algo_Unknown;
      end if;

      Skip (DER, Pos, Len, OK);
   end Parse_Algorithm_OID;

   procedure Parse_Sig_Algorithm_OID
     (DER  : in     Byte_Seq;
      Pos  : in out N32;
      Algo :    out Algorithm_ID;
      OK   : in out Boolean)
   is
      Len   : N32;
      Start : N32;
   begin
      Algo := Algo_Unknown;
      if DER (Pos) /= TAG_OID then OK := False; return; end if;
      Pos := Pos + 1;
      if Pos > DER'Last then OK := False; return; end if;
      Parse_Length (DER, Pos, Len, OK);
      if not OK then return; end if;
      Start := Pos;

      if OID_Match (DER, Start, Len, OID_SHA1_RSA) then
         Algo := Algo_RSA_PKCS1_SHA1;
      elsif OID_Match (DER, Start, Len, OID_SHA256_RSA) then
         Algo := Algo_RSA_PKCS1_SHA256;
      elsif OID_Match (DER, Start, Len, OID_SHA384_RSA) then
         Algo := Algo_RSA_PKCS1_SHA384;
      elsif OID_Match (DER, Start, Len, OID_SHA512_RSA) then
         Algo := Algo_RSA_PKCS1_SHA512;
      elsif OID_Match (DER, Start, Len, OID_RSA_PSS) then
         Algo := Algo_RSA_PSS;
      elsif OID_Match (DER, Start, Len, OID_ECDSA_SHA256) then
         Algo := Algo_ECDSA_P256_SHA256;
      elsif OID_Match (DER, Start, Len, OID_ECDSA_SHA384) then
         Algo := Algo_ECDSA_P384_SHA384;
      elsif OID_Match (DER, Start, Len, OID_Ed25519) then
         Algo := Algo_Ed25519;
      elsif OID_Match (DER, Start, Len, OID_ML_DSA_44) then
         Algo := Algo_ML_DSA_44;
      elsif OID_Match (DER, Start, Len, OID_ML_DSA_65) then
         Algo := Algo_ML_DSA_65;
      elsif OID_Match (DER, Start, Len, OID_ML_DSA_87) then
         Algo := Algo_ML_DSA_87;
      end if;

      Skip (DER, Pos, Len, OK);
   end Parse_Sig_Algorithm_OID;

   procedure Parse_SPKI_Algorithm_OID
     (DER          : in     Byte_Seq;
      Pos          : in out N32;
      Algo         :    out Algorithm_ID;
      Is_EC_PubKey :    out Boolean;
      OK           : in out Boolean)
   is
      Len   : N32;
      Start : N32;
   begin
      Algo         := Algo_Unknown;
      Is_EC_PubKey := False;
      if DER (Pos) /= TAG_OID then OK := False; return; end if;
      Pos := Pos + 1;
      if Pos > DER'Last then OK := False; return; end if;
      Parse_Length (DER, Pos, Len, OK);
      if not OK then return; end if;
      Start := Pos;

      if OID_Match (DER, Start, Len, OID_RSA) then
         Algo := Algo_RSA;
      elsif OID_Match (DER, Start, Len, OID_Ed25519) then
         Algo := Algo_Ed25519;
      elsif OID_Match (DER, Start, Len, OID_ML_DSA_44) then
         Algo := Algo_ML_DSA_44;
      elsif OID_Match (DER, Start, Len, OID_ML_DSA_65) then
         Algo := Algo_ML_DSA_65;
      elsif OID_Match (DER, Start, Len, OID_ML_DSA_87) then
         Algo := Algo_ML_DSA_87;
      elsif OID_Match (DER, Start, Len, OID_EC) then
         Is_EC_PubKey := True;
      end if;

      Skip (DER, Pos, Len, OK);
   end Parse_SPKI_Algorithm_OID;

   procedure Parse_EC_Curve_OID
     (DER   : in     Byte_Seq;
      Pos   : in out N32;
      Curve :    out Algorithm_ID;
      OK    : in out Boolean)
   is
      Len   : N32;
      Start : N32;
   begin
      Curve := Algo_Unknown;
      if DER (Pos) /= TAG_OID then OK := False; return; end if;
      Pos := Pos + 1;
      if Pos > DER'Last then OK := False; return; end if;
      Parse_Length (DER, Pos, Len, OK);
      if not OK then return; end if;
      Start := Pos;

      if OID_Match (DER, Start, Len, OID_P256) then
         Curve := Algo_EC_P256;
      elsif OID_Match (DER, Start, Len, OID_P384) then
         Curve := Algo_EC_P384;
      end if;

      Skip (DER, Pos, Len, OK);
   end Parse_EC_Curve_OID;

   procedure Parse_RSA_PSS_Params
     (DER          : in     Byte_Seq;
      Pos          : in out N32;
      Alg_End      : in     N32;
      Algo         :    out Algorithm_ID;
      Valid_Params :    out Boolean)
   is
      procedure Parse_Hash_Alg_Seq
        (P        : in out N32;
         Limit    : in     N32;
         H_Algo   :    out Algorithm_ID;
         Hash_Len :    out Byte;
         Step_OK  :    out Boolean)
      with Pre => DER'Last < N32'Last
                  and then DER'Length > 0
                  and then P >= DER'First
                  and then Limit <= DER'Last + 1
                  and then P <= Limit,
           Post => (if Step_OK then
                      P <= Limit
                      and then P >= DER'First
                      and then Hash_Len in 32 | 48 | 64
                      and then H_Algo in Algo_RSA_PSS | Algo_RSA_PSS_SHA384 | Algo_RSA_PSS_SHA512)
      is
         Seq_Len   : N32;
         Seq_End   : N32;
         OID_Len   : N32;
         OID_Start : N32;
         Len_OK    : Boolean := True;
      begin
         H_Algo   := Algo_Unknown;
         Hash_Len := 0;
         Step_OK  := False;

         if P >= Limit or else DER (P) /= TAG_SEQUENCE then
            return;
         end if;
         P := P + 1;
         if P >= Limit then
            return;
         end if;
         Parse_Length (DER, P, Seq_Len, Len_OK);
         if not Len_OK or else Seq_Len = 0 or else not Can_Read (DER, P, Seq_Len)
           or else P + Seq_Len > Limit
         then
            return;
         end if;
         Seq_End := P + Seq_Len;

         if P >= Seq_End or else DER (P) /= TAG_OID then
            return;
         end if;
         P := P + 1;
         if P >= Seq_End then
            return;
         end if;
         Parse_Length (DER, P, OID_Len, Len_OK);
         if not Len_OK or else OID_Len = 0 or else not Can_Read (DER, P, OID_Len)
           or else P + OID_Len > Seq_End
         then
            return;
         end if;
         OID_Start := P;
         if OID_Match (DER, OID_Start, OID_Len, OID_SHA256) then
            H_Algo   := Algo_RSA_PSS;
            Hash_Len := 32;
         elsif OID_Match (DER, OID_Start, OID_Len, OID_SHA384) then
            H_Algo   := Algo_RSA_PSS_SHA384;
            Hash_Len := 48;
         elsif OID_Match (DER, OID_Start, OID_Len, OID_SHA512) then
            H_Algo   := Algo_RSA_PSS_SHA512;
            Hash_Len := 64;
         else
            return;
         end if;
         P := OID_Start + OID_Len;

         --  Hash AlgorithmIdentifier params: absent or DER NULL (05 00).
         if P = Seq_End then
            Step_OK := True;
         elsif Seq_End - P = 2
           and then DER (P) = TAG_NULL
           and then DER (P + 1) = 0
         then
            P := Seq_End;
            Step_OK := True;
         end if;
      end Parse_Hash_Alg_Seq;

      Params_Len : N32;
      Params_End : N32;
      T0_Len     : N32;
      T0_End     : N32;
      T1_Len     : N32;
      T1_End     : N32;
      MGF_Len    : N32;
      MGF_OID_L  : N32;
      T2_Len     : N32;
      T2_End     : N32;
      T3_Len     : N32;
      H_Algo     : Algorithm_ID;
      H_Len      : Byte;
      MGF_Algo   : Algorithm_ID;
      MGF_H_Len  : Byte;
      Step_OK    : Boolean;
      Len_OK     : Boolean := True;
   begin
      Algo         := Algo_Unknown;
      Valid_Params := False;

      --  Outer RSASSA-PSS-params SEQUENCE must fill Pos .. Alg_End exactly.
      if Pos >= Alg_End or else DER (Pos) /= TAG_SEQUENCE then
         return;
      end if;
      Pos := Pos + 1;
      if Pos >= Alg_End then
         return;
      end if;
      Parse_Length (DER, Pos, Params_Len, Len_OK);
      if not Len_OK or else Params_Len = 0 or else not Can_Read (DER, Pos, Params_Len)
        or else Pos + Params_Len /= Alg_End
      then
         return;
      end if;
      Params_End := Pos + Params_Len;

      --  [0] EXPLICIT hashAlgorithm (required: omitted default is SHA-1)
      if Pos >= Params_End or else DER (Pos) /= 16#A0# then
         return;
      end if;
      Pos := Pos + 1;
      if Pos >= Params_End then
         return;
      end if;
      Parse_Length (DER, Pos, T0_Len, Len_OK);
      if not Len_OK or else T0_Len = 0 or else not Can_Read (DER, Pos, T0_Len)
        or else Pos + T0_Len > Params_End
      then
         return;
      end if;
      T0_End := Pos + T0_Len;
      Parse_Hash_Alg_Seq (Pos, T0_End, H_Algo, H_Len, Step_OK);
      if not Step_OK or else Pos /= T0_End then
         return;
      end if;

      --  [1] EXPLICIT maskGenAlgorithm (required: must be MGF1 with same hash)
      if Pos >= Params_End or else DER (Pos) /= 16#A1# then
         return;
      end if;
      Pos := Pos + 1;
      if Pos >= Params_End then
         return;
      end if;
      Parse_Length (DER, Pos, T1_Len, Len_OK);
      if not Len_OK or else T1_Len = 0 or else not Can_Read (DER, Pos, T1_Len)
        or else Pos + T1_Len > Params_End
      then
         return;
      end if;
      T1_End := Pos + T1_Len;

      if Pos >= T1_End or else DER (Pos) /= TAG_SEQUENCE then
         return;
      end if;
      Pos := Pos + 1;
      if Pos >= T1_End then
         return;
      end if;
      Parse_Length (DER, Pos, MGF_Len, Len_OK);
      if not Len_OK or else MGF_Len = 0 or else not Can_Read (DER, Pos, MGF_Len)
        or else Pos + MGF_Len /= T1_End
      then
         return;
      end if;

      if Pos >= T1_End or else DER (Pos) /= TAG_OID then
         return;
      end if;
      Pos := Pos + 1;
      if Pos >= T1_End then
         return;
      end if;
      Parse_Length (DER, Pos, MGF_OID_L, Len_OK);
      if not Len_OK or else MGF_OID_L = 0 or else not Can_Read (DER, Pos, MGF_OID_L)
        or else Pos + MGF_OID_L > T1_End
        or else not OID_Match (DER, Pos, MGF_OID_L, OID_MGF1)
      then
         return;
      end if;
      Pos := Pos + MGF_OID_L;

      Parse_Hash_Alg_Seq (Pos, T1_End, MGF_Algo, MGF_H_Len, Step_OK);
      if not Step_OK or else Pos /= T1_End
        or else MGF_Algo /= H_Algo or else MGF_H_Len /= H_Len
      then
         return;
      end if;

      --  [2] EXPLICIT saltLength (required: canonical INTEGER equal to H_Len)
      if Pos >= Params_End or else DER (Pos) /= 16#A2# then
         return;
      end if;
      Pos := Pos + 1;
      if Pos >= Params_End then
         return;
      end if;
      Parse_Length (DER, Pos, T2_Len, Len_OK);
      if not Len_OK or else T2_Len /= 3 or else not Can_Read (DER, Pos, T2_Len)
        or else Pos + T2_Len > Params_End
      then
         return;
      end if;
      T2_End := Pos + T2_Len;
      if DER (Pos) /= TAG_INTEGER
        or else DER (Pos + 1) /= 1
        or else DER (Pos + 2) /= H_Len
      then
         return;
      end if;
      Pos := T2_End;

      --  [3] EXPLICIT trailerField OPTIONAL (default 1 = 0xBC; reject != 1)
      if Pos < Params_End then
         if DER (Pos) /= 16#A3# then
            return;
         end if;
         Pos := Pos + 1;
         if Pos >= Params_End then
            return;
         end if;
         Parse_Length (DER, Pos, T3_Len, Len_OK);
         if not Len_OK or else T3_Len /= 3 or else not Can_Read (DER, Pos, T3_Len)
           or else Pos + T3_Len /= Params_End
         then
            return;
         end if;
         if DER (Pos) /= TAG_INTEGER
           or else DER (Pos + 1) /= 1
           or else DER (Pos + 2) /= 1
         then
            return;
         end if;
         Pos := Params_End;
      end if;

      Algo         := H_Algo;
      Valid_Params := True;
   end Parse_RSA_PSS_Params;

   ----------------------------------------------------------------------------
   --  Span comparison
   ----------------------------------------------------------------------------

   function Spans_Equal
     (DER : Byte_Seq;
      A   : Span;
      B   : Span) return Boolean
   is
      Len : N32;
   begin
      if not A.Present or not B.Present then
         return False;
      end if;
      Len := Span_Length (A);
      if Len /= Span_Length (B) then
         return False;
      end if;
      if Len = 0 then
         return True;
      end if;
      if DER'Length = 0
        or else A.First < DER'First or else B.First < DER'First
        or else A.Last > DER'Last or else B.Last > DER'Last
      then
         return False;
      end if;
      for I in N32 range 0 .. Len - 1 loop
         if DER (A.First + I) /= DER (B.First + I) then
            return False;
         end if;
      end loop;
      return True;
   end Spans_Equal;

   ----------------------------------------------------------------------------
   --  Subtree walking
   ----------------------------------------------------------------------------

   function Walk_Subtrees_Has_Tag
     (DER      : Byte_Seq;
      Subtrees : Span;
      Tag      : Byte) return Boolean
   is
      P     : N32;
      S_End : N32;
      OK    : Boolean := True;
   begin
      if not Subtrees.Present or else DER'Length = 0
        or else Subtrees.First < DER'First
        or else Subtrees.Last < Subtrees.First
        or else Subtrees.Last > DER'Last
      then
         return False;
      end if;
      P := Subtrees.First;
      S_End := Subtrees.Last + 1;
      while OK and then P < S_End and then P <= DER'Last loop
         pragma Loop_Invariant (DER'Last < N32'Last);
         pragma Loop_Invariant (P >= DER'First and P < S_End);
         pragma Loop_Variant (Decreases => S_End - P);
         if DER (P) /= TAG_SEQUENCE then
            exit;
         end if;
         declare
            GS_Len : N32;
            GS_OK  : Boolean := True;
            GS_P   : N32;
            Old_P  : constant N32 := P with Ghost;
         begin
            GS_P := P + 1;
            if GS_P > DER'Last then exit; end if;
            Parse_Length (DER, GS_P, GS_Len, GS_OK);
            if not GS_OK or else GS_Len = 0
              or else not Can_Read (DER, GS_P, GS_Len)
            then
               exit;
            end if;
            if GS_P + GS_Len <= P or else GS_P + GS_Len > S_End then
               exit;
            end if;
            pragma Assert (GS_P + GS_Len > Old_P);
            if GS_P <= DER'Last and then DER (GS_P) = Tag then
               return True;
            end if;
            P := GS_P + GS_Len;
         end;
      end loop;
      return False;
   end Walk_Subtrees_Has_Tag;

end X509.DER;

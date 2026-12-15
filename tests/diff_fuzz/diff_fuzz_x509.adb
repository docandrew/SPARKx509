--  In-process differential fuzzer: SPARKx509 vs BoringSSL (bssl::pki).
--
--  Modes:
--    cert : X509.Parse + Is_Structurally_Valid vs bssl::ParsedCertificate
--    crl  : X509.CRL.Parse vs bssl::ParseCrlCertificateList/Tbs/IDP
--    ocsp : X509.OCSP.Parse vs bssl::ParseOCSPResponse/ResponseData/Single
--    nc   : X509.Satisfies_Name_Constraints vs bssl::NameConstraints::IsPermittedCert
--
--  Usage:
--    diff_fuzz_x509 <mode> <seed_dir> <iterations> <findings_dir> [<nc_leaf_dir>]

with Ada.Command_Line;
with Ada.Directories;
with Ada.Exceptions;
with Ada.Streams;
with Ada.Streams.Stream_IO;
with Ada.Strings.Fixed;
with Ada.Strings.Unbounded;
with Ada.Text_IO;
with Interfaces;
with Interfaces.C;
with System;
with X509;
with X509.CRL;
with X509.DER_Ext;
with X509.OCSP;

procedure Diff_Fuzz_X509 is
   use Ada.Strings.Unbounded;
   use Ada.Text_IO;
   use Interfaces;
   use Interfaces.C;
   use type X509.N32;
   use type X509.Algorithm_ID;
   use type X509.OCSP.Response_Status;
   use type X509.OCSP.Cert_Status;

   Max_DER : constant := 16384;
   Max_Seeds : constant := 4096;

   ---------------------------------------------------------------------------
   --  C bindings to bssl_oracle.cc
   ---------------------------------------------------------------------------

   type Err_Tag_Buf is array (0 .. 127) of aliased char with Convention => C;

   type Bssl_Cert_Result is record
      OK               : int;
      SPKI_OK          : int;
      Sig_Algo_Match   : int;
      Has_Unknown_Crit : int;
      Version          : int;
      Is_CA            : int;
      Has_Pathlen      : int;
      Pathlen          : int;
      Has_KU           : int;
      KU_Digital_Sig   : int;
      KU_Key_Enc       : int;
      KU_Key_Cert_Sign : int;
      KU_CRL_Sign      : int;
      Has_EKU          : int;
      Has_SAN          : int;
      DNS_SAN_Count    : int;
      IP_SAN_Count     : int;
      Has_NC           : int;
      Has_Permitted_NC : int;
      Has_Excluded_NC  : int;
      NB_Year, NB_Month, NB_Day, NB_Hour, NB_Min, NB_Sec : int;
      NA_Year, NA_Month, NA_Day, NA_Hour, NA_Min, NA_Sec : int;
      PK_Algo          : int;
      Err_Tag          : Err_Tag_Buf;
   end record with Convention => C;

   type Bssl_CRL_Result is record
      OK               : int;
      Version          : int;
      Has_Next_Update  : int;
      Revoked_Count    : int;
      Has_IDP          : int;
      IDP_Only_User    : int;
      IDP_Only_CA      : int;
      Has_Unknown_Crit : int;
      Sig_Algo_Match   : int;
      Err_Tag          : Err_Tag_Buf;
   end record with Convention => C;

   type Bssl_OCSP_Result is record
      OK                : int;
      Response_Status   : int;
      Single_Count      : int;
      First_Cert_Status : int;
      Has_Unknown_Crit  : int;
      Err_Tag           : Err_Tag_Buf;
   end record with Convention => C;

   procedure Bssl_Parse_Cert
     (DER_Ptr : System.Address;
      Len     : size_t;
      Result  : access Bssl_Cert_Result)
   with Import, Convention => C, External_Name => "bssl_parse_cert";

   procedure Bssl_Parse_CRL
     (DER_Ptr : System.Address;
      Len     : size_t;
      Result  : access Bssl_CRL_Result)
   with Import, Convention => C, External_Name => "bssl_parse_crl";

   procedure Bssl_Parse_OCSP
     (DER_Ptr : System.Address;
      Len     : size_t;
      Result  : access Bssl_OCSP_Result)
   with Import, Convention => C, External_Name => "bssl_parse_ocsp";

   function Bssl_Check_NC
     (Issuer_Ptr : System.Address;
      Issuer_Len : size_t;
      Leaf_Ptr   : System.Address;
      Leaf_Len   : size_t) return int
   with Import, Convention => C, External_Name => "bssl_check_nc";

   function Bssl_Match_Hostname
     (Cert_Ptr            : System.Address;
      Cert_Len            : size_t;
      Host_Ptr            : System.Address;
      Host_Len            : size_t;
      Never_Check_Subject : int) return int
   with Import, Convention => C, External_Name => "bssl_match_hostname";

   function Bssl_Verify_Name_Match
     (A_Ptr : System.Address;
      A_Len : size_t;
      B_Ptr : System.Address;
      B_Len : size_t) return int
   with Import, Convention => C, External_Name => "bssl_verify_name_match";

   function Bssl_CRL_Lookup
     (CRL_Ptr    : System.Address;
      CRL_Len    : size_t;
      Serial_Ptr : System.Address;
      Serial_Len : size_t) return int
   with Import, Convention => C, External_Name => "bssl_crl_lookup";

   function Bssl_DP_Name_Matches
     (Cert_Ptr : System.Address;
      Cert_Len : size_t;
      CRL_Ptr  : System.Address;
      CRL_Len  : size_t) return int
   with Import, Convention => C, External_Name => "bssl_dp_name_matches";

   function Tag_To_String (Buf : Err_Tag_Buf) return String is
      S : String (1 .. 128);
      N : Natural := 0;
   begin
      for I in Buf'Range loop
         exit when Buf (I) = nul;
         N := N + 1;
         S (N) := Character (Buf (I));
      end loop;
      return S (1 .. N);
   end Tag_To_String;

   function Sanitize_Filename (S : String) return String is
      Out_S : String (1 .. Natural'Min (S'Length, 80));
      K     : Natural := 0;
   begin
      for C of S loop
         exit when K = Out_S'Last;
         K := K + 1;
         if C in 'a' .. 'z' | 'A' .. 'Z' | '0' .. '9' | '-' | '_' then
            Out_S (K) := C;
         else
            Out_S (K) := '_';
         end if;
      end loop;
      return Out_S (1 .. K);
   end Sanitize_Filename;

   ---------------------------------------------------------------------------
   --  PRNG (xoshiro256**)
   ---------------------------------------------------------------------------

   RNG_State : Unsigned_64 := 16#243F_6A88_85A3_08D3#;

   function Next_U64 return Unsigned_64 is
      Z : Unsigned_64;
   begin
      RNG_State := RNG_State + 16#9E37_79B9_7F4A_7C15#;
      Z := RNG_State;
      Z := (Z xor Shift_Right (Z, 30)) * 16#BF58_476D_1CE4_E5B9#;
      Z := (Z xor Shift_Right (Z, 27)) * 16#94D0_49BB_1331_11EB#;
      return Z xor Shift_Right (Z, 31);
   end Next_U64;

   function Rand_Mod (M : Natural) return Natural is
   begin
      if M <= 1 then return 0; end if;
      return Natural (Next_U64 mod Unsigned_64 (M));
   end Rand_Mod;

   ---------------------------------------------------------------------------
   --  Seed storage & file I/O
   ---------------------------------------------------------------------------

   type Byte_Buf_Access is access all X509.Byte_Seq;

   type Seed_Entry is record
      Data : Byte_Buf_Access := null;
      Name : Unbounded_String;
   end record;

   type Seed_List is array (1 .. Max_Seeds) of Seed_Entry;

   procedure Load_Seeds
     (Dir   : String;
      Seeds : out Seed_List;
      Count : out Natural)
   is
      use Ada.Directories;
      Search : Search_Type;
      Item   : Directory_Entry_Type;
   begin
      Count := 0;
      if not Exists (Dir) then return; end if;
      Start_Search (Search, Dir, "*.der");
      while More_Entries (Search) and Count < Max_Seeds loop
         Get_Next_Entry (Search, Item);
         declare
            Path : constant String := Full_Name (Item);
            Sz   : constant File_Size := Size (Path);
         begin
            if Sz > 0 and Sz <= File_Size (Max_DER) then
               declare
                  package SIO renames Ada.Streams.Stream_IO;
                  use Ada.Streams;
                  F    : SIO.File_Type;
                  Raw  : Stream_Element_Array (1 .. Stream_Element_Offset (Sz));
                  Last : Stream_Element_Offset;
                  Buf  : constant Byte_Buf_Access :=
                    new X509.Byte_Seq (0 .. X509.N32 (Sz) - 1);
               begin
                  SIO.Open (F, SIO.In_File, Path);
                  SIO.Read (F, Raw, Last);
                  SIO.Close (F);
                  if Last = Raw'Last then
                     for I in 0 .. Buf'Last loop
                        Buf (I) := Unsigned_8 (Raw (Stream_Element_Offset (I) + 1));
                     end loop;
                     Count := Count + 1;
                     Seeds (Count) :=
                       (Data => Buf,
                        Name => To_Unbounded_String (Simple_Name (Item)));
                  end if;
               exception
                  when others =>
                     if SIO.Is_Open (F) then SIO.Close (F); end if;
               end;
            end if;
         end;
      end loop;
      End_Search (Search);
   end Load_Seeds;

   procedure Write_DER (Path : String; Buf : X509.Byte_Seq) is
      package SIO renames Ada.Streams.Stream_IO;
      use Ada.Streams;
      F   : SIO.File_Type;
      Raw : Stream_Element_Array (1 .. Stream_Element_Offset (Buf'Length));
   begin
      for I in 0 .. Buf'Length - 1 loop
         Raw (Stream_Element_Offset (I) + 1) :=
           Stream_Element (Buf (Buf'First + X509.N32 (I)));
      end loop;
      SIO.Create (F, SIO.Out_File, Path);
      SIO.Write (F, Raw);
      SIO.Close (F);
   exception
      when others =>
         if SIO.Is_Open (F) then SIO.Close (F); end if;
   end Write_DER;

   ---------------------------------------------------------------------------
   --  Deduplicated findings tracker
   ---------------------------------------------------------------------------

   Max_Buckets : constant := 512;
   type Bucket_Rec is record
      Key       : Unbounded_String;
      Count     : Natural := 0;
      Sample_FN : Unbounded_String;
   end record;
   Buckets      : array (1 .. Max_Buckets) of Bucket_Rec;
   Bucket_Count : Natural := 0;
   Findings_Dir : Unbounded_String;

   procedure Record_Finding
     (Key    : String;
      DER    : X509.Byte_Seq;
      DER2   : X509.Byte_Seq := (1 .. 0 => 0))
   is
   begin
      for I in 1 .. Bucket_Count loop
         if To_String (Buckets (I).Key) = Key then
            Buckets (I).Count := Buckets (I).Count + 1;
            return;
         end if;
      end loop;
      if Bucket_Count < Max_Buckets then
         Bucket_Count := Bucket_Count + 1;
         declare
            Idx_Img : constant String :=
              Ada.Strings.Fixed.Trim (Natural'Image (Bucket_Count), Ada.Strings.Left);
            FN : constant String :=
              To_String (Findings_Dir) & "/" & Idx_Img & "_" &
              Sanitize_Filename (Key) & ".der";
         begin
            Buckets (Bucket_Count) :=
              (Key       => To_Unbounded_String (Key),
               Count     => 1,
               Sample_FN => To_Unbounded_String (FN));
            Write_DER (FN, DER);
            if DER2'Length > 0 then
               Write_DER (FN & ".leaf.der", DER2);
            end if;
         end;
      end if;
   end Record_Finding;

   ---------------------------------------------------------------------------
   --  ASN.1 TLV-aware + byte-level mutator
   ---------------------------------------------------------------------------

   type TLV_Node is record
      Tag_Pos     : Natural := 0;
      Len_Pos     : Natural := 0;
      Content_Pos : Natural := 0;
      Content_Len : Natural := 0;
      End_Pos     : Natural := 0; --  exclusive
      Tag         : Unsigned_8 := 0;
      Parent      : Natural := 0; --  0 = root
   end record;

   Max_Nodes : constant := 512;
   type Node_Array is array (1 .. Max_Nodes) of TLV_Node;

   procedure Scan_TLVs
     (Buf        : X509.Byte_Seq;
      Len        : Natural;
      Nodes      : out Node_Array;
      Node_Count : out Natural)
   is
      procedure Walk (Start, Limit, Parent_Idx, Depth : Natural) is
         Pos : Natural := Start;
      begin
         if Depth > 14 then return; end if;
         while Pos < Limit and Node_Count < Max_Nodes loop
            declare
               Tag     : constant Unsigned_8 := Buf (X509.N32 (Pos));
               L_Pos   : constant Natural := Pos + 1;
               C_Pos   : Natural;
               C_Len   : Natural;
               L_Byte  : Unsigned_8;
               N_Bytes : Natural;
               My_Idx  : Natural;
            begin
               exit when L_Pos >= Limit;
               L_Byte := Buf (X509.N32 (L_Pos));
               if L_Byte < 16#80# then
                  C_Len := Natural (L_Byte);
                  C_Pos := L_Pos + 1;
               elsif L_Byte = 16#80# or L_Byte > 16#84# then
                  exit;
               else
                  N_Bytes := Natural (L_Byte and 16#7F#);
                  exit when L_Pos + N_Bytes >= Limit;
                  C_Len := 0;
                  for K in 1 .. N_Bytes loop
                     exit when C_Len > 1_000_000;
                     C_Len := C_Len * 256 + Natural (Buf (X509.N32 (L_Pos + K)));
                  end loop;
                  C_Pos := L_Pos + 1 + N_Bytes;
               end if;
               exit when C_Pos > Limit or else C_Len > Limit - C_Pos;

               Node_Count := Node_Count + 1;
               My_Idx := Node_Count;
               Nodes (My_Idx) :=
                 (Tag_Pos     => Pos,
                  Len_Pos     => L_Pos,
                  Content_Pos => C_Pos,
                  Content_Len => C_Len,
                  End_Pos     => C_Pos + C_Len,
                  Tag         => Tag,
                  Parent      => Parent_Idx);

               --  Recurse into constructed TLVs AND OCTET STRING / BIT STRING
               --  wrapping DER extensions/SPKI!
               if (Tag and 16#20#) /= 0 and C_Len > 0 then
                  Walk (C_Pos, C_Pos + C_Len, My_Idx, Depth + 1);
               elsif Tag = 16#04# and then C_Len >= 2
                  and then Buf (X509.N32 (C_Pos)) in 16#30# | 16#31# | 16#03# | 16#02# | 16#04#
               then
                  Walk (C_Pos, C_Pos + C_Len, My_Idx, Depth + 1);
               elsif Tag = 16#03# and then C_Len >= 3
                  and then Buf (X509.N32 (C_Pos)) = 0
                  and then Buf (X509.N32 (C_Pos + 1)) = 16#30#
               then
                  Walk (C_Pos + 1, C_Pos + C_Len, My_Idx, Depth + 1);
               end if;

               Pos := C_Pos + C_Len;
            end;
         end loop;
      end Walk;
   begin
      Node_Count := 0;
      if Len > 0 then
         Walk (0, Len, 0, 0);
      end if;
   end Scan_TLVs;

   --  Encode a DER length into Out_L (1..4), returning byte count
   procedure Encode_Len
     (V     : Natural;
      Out_L : out X509.Byte_Seq;
      Count : out Natural)
   is
   begin
      Out_L := (others => 0);
      if V < 128 then
         Out_L (0) := Unsigned_8 (V);
         Count := 1;
      elsif V < 256 then
         Out_L (0) := 16#81#;
         Out_L (1) := Unsigned_8 (V);
         Count := 2;
      elsif V < 65536 then
         Out_L (0) := 16#82#;
         Out_L (1) := Unsigned_8 (V / 256);
         Out_L (2) := Unsigned_8 (V mod 256);
         Count := 3;
      else
         Out_L (0) := 16#83#;
         Out_L (1) := Unsigned_8 ((V / 65536) mod 256);
         Out_L (2) := Unsigned_8 ((V / 256) mod 256);
         Out_L (3) := Unsigned_8 (V mod 256);
         Count := 4;
      end if;
   end Encode_Len;

   --  Replace slice [Rep_Start .. Rep_End - 1] with Ins (0 .. Ins_Len - 1)
   --  and fix ancestor TLV lengths in-place so the mutated DER stays valid
   --  outside the mutated node!
   procedure Splice_And_Fix_Ancestors
     (Buf       : in out X509.Byte_Seq;
      Len       : in out Natural;
      Nodes     : Node_Array;
      Target    : Natural;
      Rep_Start : Natural;
      Rep_End   : Natural;
      Ins       : X509.Byte_Seq;
      Ins_Len   : Natural)
   is
      Old_Span : constant Natural := Rep_End - Rep_Start;
      Delta_B  : constant Integer := Integer (Ins_Len) - Integer (Old_Span);
      New_Len  : constant Integer := Integer (Len) + Delta_B;
      Tmp      : X509.Byte_Seq (0 .. Max_DER - 1);
      Cur_Delta : Integer := Delta_B;
      Anc      : Natural := Target;
   begin
      if New_Len <= 0 or New_Len > Max_DER then return; end if;

      --  Perform initial splice into Tmp
      if Rep_Start > 0 then
         Tmp (0 .. X509.N32 (Rep_Start - 1)) := Buf (0 .. X509.N32 (Rep_Start - 1));
      end if;
      if Ins_Len > 0 then
         Tmp (X509.N32 (Rep_Start) .. X509.N32 (Rep_Start + Ins_Len - 1)) :=
           Ins (Ins'First .. Ins'First + X509.N32 (Ins_Len - 1));
      end if;
      if Rep_End < Len then
         Tmp (X509.N32 (Rep_Start + Ins_Len) .. X509.N32 (New_Len - 1)) :=
           Buf (X509.N32 (Rep_End) .. X509.N32 (Len - 1));
      end if;
      Buf (0 .. X509.N32 (New_Len - 1)) := Tmp (0 .. X509.N32 (New_Len - 1));
      Len := Natural (New_Len);

      --  Walk up ancestor chain fixing each enclosing TLV length field
      while Anc /= 0 and Cur_Delta /= 0 loop
         declare
            N        : constant TLV_Node := Nodes (Anc);
            Old_LLen : constant Natural := N.Content_Pos - N.Len_Pos;
            New_CLen : constant Integer := Integer (N.Content_Len) + Cur_Delta;
            New_L    : X509.Byte_Seq (0 .. 3);
            New_LLen : Natural;
            LDiff    : Integer;
         begin
            exit when New_CLen < 0;
            Encode_Len (Natural (New_CLen), New_L, New_LLen);
            LDiff := Integer (New_LLen) - Integer (Old_LLen);
            exit when Integer (Len) + LDiff > Max_DER or Integer (Len) + LDiff <= 0;
            if LDiff = 0 then
               Buf (X509.N32 (N.Len_Pos) .. X509.N32 (N.Len_Pos + New_LLen - 1)) :=
                 New_L (0 .. X509.N32 (New_LLen - 1));
            else
               if N.Len_Pos > 0 then
                  Tmp (0 .. X509.N32 (N.Len_Pos - 1)) :=
                    Buf (0 .. X509.N32 (N.Len_Pos - 1));
               end if;
               Tmp (X509.N32 (N.Len_Pos) .. X509.N32 (N.Len_Pos + New_LLen - 1)) :=
                 New_L (0 .. X509.N32 (New_LLen - 1));
               Tmp (X509.N32 (N.Len_Pos + New_LLen) .. X509.N32 (Integer (Len) + LDiff - 1)) :=
                 Buf (X509.N32 (N.Content_Pos) .. X509.N32 (Len - 1));
               Len := Natural (Integer (Len) + LDiff);
               Buf (0 .. X509.N32 (Len - 1)) := Tmp (0 .. X509.N32 (Len - 1));
               Cur_Delta := Cur_Delta + LDiff;
            end if;
            Anc := N.Parent;
         end;
      end loop;
   end Splice_And_Fix_Ancestors;

   procedure Mutate_DER
     (Buf : in out X509.Byte_Seq;
      Len : in out Natural)
   is
      Nodes      : Node_Array;
      Node_Count : Natural;
      Steps      : constant Natural := 1 + Rand_Mod (6);
   begin
      for Step in 1 .. Steps loop
         Scan_TLVs (Buf, Len, Nodes, Node_Count);
         declare
            Op : constant Natural := Rand_Mod (14);
         begin
            if Node_Count >= 2 and Op < 11 then
               declare
                  Idx : constant Natural := 1 + Rand_Mod (Node_Count);
                  N   : constant TLV_Node := Nodes (Idx);
               begin
                  case Op is
                     when 0 | 1 =>
                        --  Flip bit inside node content
                        if N.Content_Len > 0 then
                           declare
                              P : constant Natural := N.Content_Pos + Rand_Mod (N.Content_Len);
                              B : constant Unsigned_8 := Shift_Left (Unsigned_8 (1), Rand_Mod (8));
                           begin
                              Buf (X509.N32 (P)) := Buf (X509.N32 (P)) xor B;
                           end;
                        end if;
                     when 2 =>
                        --  Mutate tag byte (constructed bit, context tags, string/time tags)
                        declare
                           Interesting_Tags : constant array (0 .. 19) of Unsigned_8 :=
                             (16#01#, 16#02#, 16#03#, 16#04#, 16#05#, 16#06#,
                              16#0C#, 16#13#, 16#14#, 16#16#, 16#17#, 16#18#,
                              16#1C#, 16#1E#, 16#1F#, 16#30#, 16#80#, 16#81#,
                              16#A0#, 16#A1#);
                        begin
                           if Rand_Mod (2) = 0 then
                              Buf (X509.N32 (N.Tag_Pos)) := Buf (X509.N32 (N.Tag_Pos)) xor 16#20#;
                           else
                              Buf (X509.N32 (N.Tag_Pos)) := Interesting_Tags (Rand_Mod (20));
                           end if;
                        end;
                     when 3 =>
                        --  Inject trailing garbage inside TLV and fix ancestor lengths!
                        declare
                           Extra : X509.Byte_Seq (0 .. 3) := (16#05#, 16#00#, 16#00#, 16#FF#);
                           ELen  : constant Natural := 1 + Rand_Mod (4);
                        begin
                           if Rand_Mod (2) = 0 then
                              Extra (0) := Unsigned_8 (Rand_Mod (256));
                           end if;
                           Splice_And_Fix_Ancestors
                             (Buf, Len, Nodes, Idx, N.End_Pos, N.End_Pos, Extra, ELen);
                        end;
                     when 4 =>
                        --  Truncate TLV content by 1..4 bytes and fix ancestor lengths
                        if N.Content_Len >= 1 then
                           declare
                              Drop : constant Natural := 1 + Rand_Mod (Natural'Min (4, N.Content_Len));
                              Empty : constant X509.Byte_Seq (0 .. 0) := (0 => 0);
                           begin
                              Splice_And_Fix_Ancestors
                                (Buf, Len, Nodes, Idx, N.End_Pos - Drop, N.End_Pos, Empty, 0);
                           end;
                        end if;
                     when 5 =>
                        --  Duplicate this child TLV inside its parent SEQUENCE!
                        if N.Parent /= 0 and N.End_Pos - N.Tag_Pos <= 512 then
                           declare
                              TLen : constant Natural := N.End_Pos - N.Tag_Pos;
                              Copy : X509.Byte_Seq (0 .. X509.N32 (TLen - 1));
                           begin
                              Copy := Buf (X509.N32 (N.Tag_Pos) .. X509.N32 (N.End_Pos - 1));
                              Splice_And_Fix_Ancestors
                                (Buf, Len, Nodes, N.Parent, N.End_Pos, N.End_Pos, Copy, TLen);
                           end;
                        end if;
                     when 6 =>
                        --  Delete this child TLV from its parent SEQUENCE
                        if N.Parent /= 0 then
                           declare
                              Empty : constant X509.Byte_Seq (0 .. 0) := (0 => 0);
                           begin
                              Splice_And_Fix_Ancestors
                                (Buf, Len, Nodes, N.Parent, N.Tag_Pos, N.End_Pos, Empty, 0);
                           end;
                        end if;
                     when 7 =>
                        --  Swap with next sibling if same parent
                        if Idx < Node_Count and N.Parent /= 0 then
                           for J in Idx + 1 .. Node_Count loop
                              if Nodes (J).Parent = N.Parent and Nodes (J).Tag_Pos = N.End_Pos then
                                 declare
                                    M    : constant TLV_Node := Nodes (J);
                                    ALen : constant Natural := N.End_Pos - N.Tag_Pos;
                                    BLen : constant Natural := M.End_Pos - M.Tag_Pos;
                                    Comb : X509.Byte_Seq (0 .. X509.N32 (ALen + BLen - 1));
                                 begin
                                    Comb (0 .. X509.N32 (BLen - 1)) :=
                                      Buf (X509.N32 (M.Tag_Pos) .. X509.N32 (M.End_Pos - 1));
                                    Comb (X509.N32 (BLen) .. X509.N32 (ALen + BLen - 1)) :=
                                      Buf (X509.N32 (N.Tag_Pos) .. X509.N32 (N.End_Pos - 1));
                                    Buf (X509.N32 (N.Tag_Pos) .. X509.N32 (M.End_Pos - 1)) := Comb;
                                 end;
                                 exit;
                              end if;
                           end loop;
                        end if;
                     when 8 =>
                        --  Non-canonical DER encoding (non-minimal length, boolean 0x01,
                        --  BIT STRING unused bits, INTEGER leading 0x00/0xFF)
                        if N.Tag = 16#01# and N.Content_Len = 1 then
                           declare
                              Vals : constant array (0 .. 3) of Unsigned_8 :=
                                (16#00#, 16#01#, 16#7F#, 16#FF#);
                           begin
                              Buf (X509.N32 (N.Content_Pos)) := Vals (Rand_Mod (4));
                           end;
                        elsif N.Tag = 16#03# and N.Content_Len >= 2 then
                           if Rand_Mod (2) = 0 then
                              Buf (X509.N32 (N.Content_Pos)) := Unsigned_8 (Rand_Mod (10));
                           else
                              Buf (X509.N32 (N.End_Pos - 1)) :=
                                Buf (X509.N32 (N.End_Pos - 1)) or 16#01#;
                           end if;
                        elsif N.Tag = 16#02# and N.Content_Len >= 1 then
                           declare
                              Pre : constant X509.Byte_Seq (0 .. 0) :=
                                (0 => (if Rand_Mod (2) = 0 then 16#00# else 16#FF#));
                           begin
                              Splice_And_Fix_Ancestors
                                (Buf, Len, Nodes, Idx, N.Content_Pos, N.Content_Pos, Pre, 1);
                           end;
                        elsif N.Content_Len < 128 and N.Content_Pos - N.Len_Pos = 1 then
                           --  Convert short-form length to non-minimal long-form 0x81 <len>
                           declare
                              Bad_L : constant X509.Byte_Seq (0 .. 1) :=
                                (16#81#, Unsigned_8 (N.Content_Len));
                           begin
                              Splice_And_Fix_Ancestors
                                (Buf, Len, Nodes, N.Parent, N.Len_Pos, N.Content_Pos, Bad_L, 2);
                           end;
                        end if;
                     when 9 =>
                        --  Targeted Time mutation (year boundary, leap day, missing Z, +0000)
                        if (N.Tag = 16#17# or N.Tag = 16#18#) and N.Content_Len >= 6 then
                           case Rand_Mod (4) is
                              when 0 =>
                                 --  Swap UTCTime <-> GeneralizedTime
                                 Buf (X509.N32 (N.Tag_Pos)) :=
                                   (if N.Tag = 16#17# then 16#18# else 16#17#);
                              when 1 =>
                                 --  Set year to 2050 / 1949 / 50 / 49
                                 if N.Tag = 16#17# then
                                    Buf (X509.N32 (N.Content_Pos)) := Character'Pos ('5');
                                    Buf (X509.N32 (N.Content_Pos + 1)) := Character'Pos ('0');
                                 else
                                    Buf (X509.N32 (N.Content_Pos)) := Character'Pos ('2');
                                    Buf (X509.N32 (N.Content_Pos + 1)) := Character'Pos ('0');
                                    Buf (X509.N32 (N.Content_Pos + 2)) := Character'Pos ('4');
                                    Buf (X509.N32 (N.Content_Pos + 3)) := Character'Pos ('9');
                                 end if;
                              when 2 =>
                                 --  Corrupt trailing 'Z'
                                 Buf (X509.N32 (N.End_Pos - 1)) := Character'Pos ('z');
                              when others =>
                                 --  Set seconds to 60 (leap second) or hour to 24
                                 if N.Content_Len >= 13 then
                                    Buf (X509.N32 (N.End_Pos - 3)) := Character'Pos ('6');
                                    Buf (X509.N32 (N.End_Pos - 2)) := Character'Pos ('0');
                                 end if;
                           end case;
                        end if;
                     when others =>
                        --  Indefinite length 0x80
                        if N.Content_Pos - N.Len_Pos = 1 then
                           Buf (X509.N32 (N.Len_Pos)) := 16#80#;
                        end if;
                  end case;
               end;
            else
               --  Raw byte-level mutations
               if Len > 2 then
                  case Rand_Mod (4) is
                     when 0 =>
                        declare
                           P : constant Natural := Rand_Mod (Len);
                        begin
                           Buf (X509.N32 (P)) := Unsigned_8 (Rand_Mod (256));
                        end;
                     when 1 =>
                        --  Append trailing bytes after outer TLV
                        if Len + 2 <= Max_DER then
                           Buf (X509.N32 (Len)) := 16#00#;
                           Buf (X509.N32 (Len + 1)) := 16#00#;
                           Len := Len + 2;
                        end if;
                     when 2 =>
                        --  Truncate outer buffer
                        Len := 1 + Rand_Mod (Len - 1);
                     when others =>
                        declare
                           P : constant Natural := Rand_Mod (Len);
                           B : constant Unsigned_8 := Shift_Left (Unsigned_8 (1), Rand_Mod (8));
                        begin
                           Buf (X509.N32 (P)) := Buf (X509.N32 (P)) xor B;
                        end;
                  end case;
               end if;
            end if;
         end;
      end loop;
   end Mutate_DER;

   ---------------------------------------------------------------------------
   --  Helpers to diagnose which X509 structural check rejected a cert
   ---------------------------------------------------------------------------

   function Spark_Reject_Reason
     (Cert : X509.Certificate;
      OK   : Boolean;
      Now  : X509.Date_Time) return String
   is
   begin
      if not OK then return "parse_fail"; end if;
      if X509.Has_Bad_DER (Cert) then return "bad_der"; end if;
      if X509.Has_Bad_Ext_Content (Cert) then return "bad_ext_content"; end if;
      if X509.Has_Unknown_Critical_Extension (Cert) then return "unknown_crit"; end if;
      if X509.Has_Unhandled_Critical_Policy (Cert) then return "unhandled_crit_policy"; end if;
      if X509.Has_Duplicate_Extension (Cert) then return "dup_ext"; end if;
      if X509.Has_Bad_Serial (Cert) then return "bad_serial"; end if;
      if X509.Has_Bad_Time_Format (Cert) then return "bad_time_fmt"; end if;
      if not X509.Is_Date_Valid (Cert, Now) then return "bad_date_order"; end if;
      if X509.Has_Bad_SAN (Cert) then return "bad_san"; end if;
      if X509.Has_SAN_Subject_Error (Cert) then return "san_subject_err"; end if;
      if X509.Has_SAN_Critical_With_Subject (Cert) then return "san_crit_with_subj"; end if;
      if X509.Has_Bad_PubKey (Cert) then return "bad_pubkey"; end if;
      if X509.Has_Empty_Key_Usage_Value (Cert) then return "empty_ku"; end if;
      if X509.Has_Key_Cert_Sign_Without_CA (Cert) then return "kcs_no_ca"; end if;
      if X509.Has_Path_Len_Without_CA (Cert) then return "pathlen_no_ca"; end if;
      if X509.Has_Bad_Extension_Criticality (Cert) then return "bad_ext_crit"; end if;
      if X509.CA_Missing_Subject_Key_ID (Cert) then return "ca_no_skid"; end if;
      if X509.Has_AKID_Missing_Key_ID (Cert) then return "akid_no_keyid"; end if;
      if X509.Has_Bad_AKID (Cert) then return "bad_akid"; end if;
      if X509.Has_Bad_Subject_Encoding (Cert) then return "bad_subj_enc"; end if;
      if X509.Has_Bad_EKU_Content (Cert) then return "bad_eku"; end if;
      if X509.Has_Bad_CRL_DP (Cert) then return "bad_crl_dp"; end if;
      if X509.Has_Bad_Cert_Policy (Cert) then return "bad_cert_policy"; end if;
      if X509.Has_Name_Constraints_NonCA (Cert) then return "nc_nonca"; end if;
      if X509.Has_Bad_Inhibit_Value (Cert) then return "bad_inhibit"; end if;
      if X509.Has_Unique_ID_Version_Error (Cert) then return "uid_ver_err"; end if;
      if X509.Has_V3_UniqueID_NoExts (Cert) then return "v3_uid_no_exts"; end if;
      if X509.Sig_Algorithm (Cert) = X509.Algo_Unknown
        or else X509.Sig_Algorithm_2 (Cert) = X509.Algo_Unknown
        or else X509.Sig_Algorithm (Cert) /= X509.Sig_Algorithm_2 (Cert)
      then
         return "sig_algo";
      end if;
      if X509.PK_Algorithm (Cert) = X509.Algo_Unknown then return "pk_algo"; end if;
      return "other_struct";
   end Spark_Reject_Reason;

   function Algo_To_Bssl_PK (A : X509.Algorithm_ID) return int is
   begin
      case A is
         when X509.Algo_RSA => return 1;
         when X509.Algo_EC_P256 => return 2;
         when X509.Algo_EC_P384 => return 3;
         when X509.Algo_Ed25519 | X509.Algo_EC_Ed25519 => return 4;
         when others => return 0;
      end case;
   end Algo_To_Bssl_PK;

   ---------------------------------------------------------------------------
   --  Evaluators
   ---------------------------------------------------------------------------

   Cert_Eval_Count : Natural := 0;
   Cert_Both_Valid : Natural := 0;

   procedure Eval_Cert (DER : X509.Byte_Seq) is
      Cert : X509.Certificate;
      OK   : Boolean := False;
      B    : aliased Bssl_Cert_Result;
      Now  : X509.Date_Time := (2025, 1, 1, 0, 0, 0);
      S_Val, B_Val : Boolean;
   begin
      Cert_Eval_Count := Cert_Eval_Count + 1;
      begin
         X509.Parse (DER, Cert, OK);
      exception
         when E : others =>
            Record_Finding ("CERT_SPARK_EXC_" & Ada.Exceptions.Exception_Name (E), DER);
            return;
      end;

      if OK then
         Now := X509.Not_Before (Cert);
      end if;

      begin
         S_Val := OK and then X509.Is_Structurally_Valid (Cert, Now);
      exception
         when E : others =>
            Record_Finding ("CERT_STRUCT_EXC_" & Ada.Exceptions.Exception_Name (E), DER);
            return;
      end;

      Bssl_Parse_Cert (DER (DER'First)'Address, size_t (DER'Length), B'Access);

      --  Exclude Ed25519 / ML-DSA certs from BSSL sig/spki mismatch noise
      --  (BoringSSL WebPKI intentionally omits Ed25519 certs; ML-DSA SPKI in
      --  EVP_parse_public_key is separate).
      declare
         Is_Ed_Or_PQ : constant Boolean :=
           OK and then
           (X509.Sig_Algorithm (Cert) = X509.Algo_Ed25519
            or else X509.PK_Algorithm (Cert) in X509.Algo_Ed25519 | X509.Algo_EC_Ed25519
            or else X509.Is_Post_Quantum_Algorithm (X509.Sig_Algorithm (Cert))
            or else X509.Is_Post_Quantum_Algorithm (X509.PK_Algorithm (Cert)));
      begin
         B_Val := B.OK = 1 and then B.SPKI_OK = 1
           and then B.Sig_Algo_Match = 1 and then B.Has_Unknown_Crit = 0;

         if S_Val and not B_Val and not Is_Ed_Or_PQ then
            if B.OK = 0 then
               Record_Finding ("CERT_SPARK_ACC_BSSL_REJ__" & Tag_To_String (B.Err_Tag), DER);
            elsif B.SPKI_OK = 0 then
               Record_Finding ("CERT_SPARK_ACC_BSSL_BAD_SPKI", DER);
            elsif B.Sig_Algo_Match = 0 then
               Record_Finding ("CERT_SPARK_ACC_BSSL_SIG_ALGO_MISMATCH", DER);
            elsif B.Has_Unknown_Crit = 1 then
               Record_Finding ("CERT_SPARK_ACC_BSSL_UNKNOWN_CRIT", DER);
            end if;
         elsif S_Val and B_Val then
            Cert_Both_Valid := Cert_Both_Valid + 1;
            if X509.Version (Cert) /= Natural (B.Version) then
               Record_Finding ("CERT_FIELD_DIFF_VERSION", DER);
            end if;
            if X509.Is_CA (Cert) /= (B.Is_CA = 1) then
               Record_Finding ("CERT_FIELD_DIFF_IS_CA", DER);
            end if;
            if X509.Has_Path_Len_Constraint (Cert) /= (B.Has_Pathlen = 1)
              or else (B.Has_Pathlen = 1 and then X509.Path_Len_Constraint (Cert) /= Natural (B.Pathlen))
            then
               Record_Finding ("CERT_FIELD_DIFF_PATHLEN", DER);
            end if;
            if X509.Has_Key_Usage (Cert) /= (B.Has_KU = 1) then
               Record_Finding ("CERT_FIELD_DIFF_HAS_KU", DER);
            elsif B.Has_KU = 1 then
               if X509.KU_Digital_Signature (Cert) /= (B.KU_Digital_Sig = 1)
                 or else X509.KU_Key_Encipherment (Cert) /= (B.KU_Key_Enc = 1)
                 or else X509.KU_Key_Cert_Sign (Cert) /= (B.KU_Key_Cert_Sign = 1)
                 or else X509.KU_CRL_Sign (Cert) /= (B.KU_CRL_Sign = 1)
               then
                  Record_Finding ("CERT_FIELD_DIFF_KU_BITS", DER);
               end if;
            end if;
            if X509.Has_Name_Constraints (Cert) /= (B.Has_NC = 1) then
               Record_Finding ("CERT_FIELD_DIFF_HAS_NC", DER);
            elsif B.Has_NC = 1 then
               if X509.Has_Permitted_Subtrees (Cert) /= (B.Has_Permitted_NC = 1)
                 or else X509.Has_Excluded_Subtrees (Cert) /= (B.Has_Excluded_NC = 1)
               then
                  Record_Finding ("CERT_FIELD_DIFF_NC_SUBTREES", DER);
               end if;
            end if;
            if Algo_To_Bssl_PK (X509.PK_Algorithm (Cert)) /= B.PK_Algo then
               Record_Finding ("CERT_FIELD_DIFF_PK_ALGO", DER);
            end if;
            if B.DNS_SAN_Count <= 16 and then X509.SAN_Count (Cert) /= Natural (B.DNS_SAN_Count) then
               Record_Finding ("CERT_FIELD_DIFF_DNS_SAN_COUNT", DER);
            end if;
            if B.IP_SAN_Count <= 16 and then X509.IP_SAN_Count (Cert) /= Natural (B.IP_SAN_Count) then
               Record_Finding ("CERT_FIELD_DIFF_IP_SAN_COUNT", DER);
            end if;
            declare
               NB : constant X509.Date_Time := X509.Not_Before (Cert);
               NA : constant X509.Date_Time := X509.Not_After (Cert);
            begin
               if NB.Year /= Natural (B.NB_Year) or NB.Month /= Natural (B.NB_Month)
                 or NB.Day /= Natural (B.NB_Day) or NB.Hour /= Natural (B.NB_Hour)
                 or NB.Minute /= Natural (B.NB_Min) or NB.Second /= Natural (B.NB_Sec)
                 or NA.Year /= Natural (B.NA_Year) or NA.Month /= Natural (B.NA_Month)
                 or NA.Day /= Natural (B.NA_Day) or NA.Hour /= Natural (B.NA_Hour)
                 or NA.Minute /= Natural (B.NA_Min) or NA.Second /= Natural (B.NA_Sec)
               then
                  Record_Finding ("CERT_FIELD_DIFF_VALIDITY_TIME", DER);
               end if;
            end;
         elsif B_Val and not S_Val then
            Record_Finding ("CERT_BSSL_ACC_SPARK_REJ__" & Spark_Reject_Reason (Cert, OK, Now), DER);
         end if;
      end;
   end Eval_Cert;

   CRL_Eval_Count : Natural := 0;
   CRL_Both_Valid : Natural := 0;

   procedure Eval_CRL (DER : X509.Byte_Seq) is
      V     : X509.CRL.CRL_View;
      OK    : Boolean := False;
      B     : aliased Bssl_CRL_Result;
      S_Val, B_Val : Boolean;
   begin
      CRL_Eval_Count := CRL_Eval_Count + 1;
      begin
         X509.CRL.Parse (DER, V, OK);
      exception
         when E : others =>
            Record_Finding ("CRL_SPARK_EXC_" & Ada.Exceptions.Exception_Name (E), DER);
            return;
      end;

      S_Val := OK
        and then not X509.CRL.Has_Unknown_Critical_Extension (V)
        and then not X509.CRL.Has_Bad_Extension (V)
        and then not X509.CRL.Has_Critical_Entry_Extension (V)
        and then X509.CRL.Sig_Algorithm (V) /= X509.Algo_Unknown
        and then X509.CRL.Sig_Algorithm (V) = X509.CRL.Sig_Algorithm_2 (V);

      Bssl_Parse_CRL (DER (DER'First)'Address, size_t (DER'Length), B'Access);

      declare
         Is_Ed : constant Boolean :=
           OK and then X509.CRL.Sig_Algorithm (V) = X509.Algo_Ed25519;
      begin
         B_Val := B.OK = 1 and then B.Sig_Algo_Match = 1 and then B.Has_Unknown_Crit = 0;

         if S_Val and not B_Val and not Is_Ed then
            if B.OK = 0 then
               Record_Finding ("CRL_SPARK_ACC_BSSL_REJ__" & Tag_To_String (B.Err_Tag), DER);
            elsif B.Sig_Algo_Match = 0 then
               Record_Finding ("CRL_SPARK_ACC_BSSL_SIG_ALGO_MISMATCH", DER);
            elsif B.Has_Unknown_Crit = 1 then
               Record_Finding ("CRL_SPARK_ACC_BSSL_UNKNOWN_CRIT", DER);
            end if;
         elsif S_Val and B_Val then
            CRL_Both_Valid := CRL_Both_Valid + 1;
            if X509.CRL.Version (V) /= Natural (B.Version) then
               Record_Finding ("CRL_FIELD_DIFF_VERSION", DER);
            end if;
            if X509.CRL.Has_Next_Update (V) /= (B.Has_Next_Update = 1) then
               Record_Finding ("CRL_FIELD_DIFF_NEXT_UPDATE", DER);
            end if;
            if X509.CRL.Revoked_Count (V) /= X509.N32 (B.Revoked_Count) then
               Record_Finding ("CRL_FIELD_DIFF_REVOKED_COUNT", DER);
            end if;
            if X509.CRL.Has_IDP (V) /= (B.Has_IDP = 1) then
               Record_Finding ("CRL_FIELD_DIFF_HAS_IDP", DER);
            elsif B.Has_IDP = 1 then
               if X509.CRL.IDP_Only_User_Certs (V) /= (B.IDP_Only_User = 1)
                 or else X509.CRL.IDP_Only_CA_Certs (V) /= (B.IDP_Only_CA = 1)
               then
                  Record_Finding ("CRL_FIELD_DIFF_IDP_FLAGS", DER);
               end if;
            end if;
         elsif B_Val and not S_Val then
            if not OK then
               Record_Finding ("CRL_BSSL_ACC_SPARK_REJ__parse_fail", DER);
            elsif X509.CRL.Has_Bad_Extension (V) then
               Record_Finding ("CRL_BSSL_ACC_SPARK_REJ__bad_ext", DER);
            elsif X509.CRL.Has_Unknown_Critical_Extension (V) then
               Record_Finding ("CRL_BSSL_ACC_SPARK_REJ__unknown_crit", DER);
            elsif X509.CRL.Has_Critical_Entry_Extension (V) then
               Record_Finding ("CRL_BSSL_ACC_SPARK_REJ__crit_entry_ext", DER);
            else
               Record_Finding ("CRL_BSSL_ACC_SPARK_REJ__sig_algo", DER);
            end if;
         end if;
      end;
   end Eval_CRL;

   OCSP_Eval_Count : Natural := 0;
   OCSP_Both_Valid : Natural := 0;

   procedure Eval_OCSP (DER : X509.Byte_Seq) is
      V     : X509.OCSP.OCSP_View;
      OK    : Boolean := False;
      B     : aliased Bssl_OCSP_Result;
      S_Val, B_Val : Boolean;
      Single_Crit : Boolean := False;
   begin
      OCSP_Eval_Count := OCSP_Eval_Count + 1;
      begin
         X509.OCSP.Parse (DER, V, OK);
      exception
         when E : others =>
            Record_Finding ("OCSP_SPARK_EXC_" & Ada.Exceptions.Exception_Name (E), DER);
            return;
      end;

      if OK and then X509.OCSP.Has_Basic_Response (V) then
         for I in 1 .. X509.OCSP.Response_Count (V) loop
            if X509.OCSP.Get_Response (V, I).Unknown_Critical then
               Single_Crit := True;
            end if;
         end loop;
      end if;

      S_Val := OK and then
        (not X509.OCSP.Has_Basic_Response (V)
         or else (not X509.OCSP.Has_Unknown_Critical_Extension (V)
                  and then not Single_Crit
                  and then X509.OCSP.Sig_Algorithm (V) /= X509.Algo_Unknown));

      Bssl_Parse_OCSP (DER (DER'First)'Address, size_t (DER'Length), B'Access);
      B_Val := B.OK = 1 and then B.Has_Unknown_Crit = 0;

      if S_Val and not B_Val then
         if B.OK = 0 then
            Record_Finding ("OCSP_SPARK_ACC_BSSL_REJ__" & Tag_To_String (B.Err_Tag), DER);
         else
            Record_Finding ("OCSP_SPARK_ACC_BSSL_UNKNOWN_CRIT", DER);
         end if;
      elsif S_Val and B_Val then
         OCSP_Both_Valid := OCSP_Both_Valid + 1;
         if X509.OCSP.Has_Basic_Response (V) then
            if X509.OCSP.Response_Count (V) /= Natural (B.Single_Count) then
               Record_Finding ("OCSP_FIELD_DIFF_SINGLE_COUNT", DER);
            elsif B.Single_Count > 0 then
               declare
                  S0 : constant X509.OCSP.Cert_Status := X509.OCSP.Get_Response (V, 1).Status;
                  Exp : constant int :=
                    (case S0 is
                       when X509.OCSP.Status_Good => 0,
                       when X509.OCSP.Status_Revoked => 1,
                       when X509.OCSP.Status_Unknown => 2);
               begin
                  if Exp /= B.First_Cert_Status then
                     Record_Finding ("OCSP_FIELD_DIFF_CERT_STATUS", DER);
                  end if;
               end;
            end if;
         end if;
      elsif B_Val and not S_Val then
         if not OK then
            Record_Finding ("OCSP_BSSL_ACC_SPARK_REJ__parse_fail", DER);
         elsif X509.OCSP.Has_Unknown_Critical_Extension (V) or Single_Crit then
            Record_Finding ("OCSP_BSSL_ACC_SPARK_REJ__unknown_crit", DER);
         else
            Record_Finding ("OCSP_BSSL_ACC_SPARK_REJ__sig_algo", DER);
         end if;
      end if;
   end Eval_OCSP;

   NC_Eval_Count : Natural := 0;

   procedure Eval_NC (Issuer_DER, Leaf_DER : X509.Byte_Seq) is
      IC, LC : X509.Certificate;
      IOK, LOK : Boolean;
      S_Perm : Boolean;
      B_Perm : int;
   begin
      X509.Parse (Issuer_DER, IC, IOK);
      if not IOK or else not X509.Has_Name_Constraints (IC)
        or else X509.Has_Bad_Ext_Content (IC) or else X509.Has_Bad_DER (IC)
      then
         return;
      end if;
      X509.Parse (Leaf_DER, LC, LOK);
      if not LOK or else X509.Has_Bad_DER (LC) or else X509.Has_Bad_SAN (LC) then
         return;
      end if;

      B_Perm := Bssl_Check_NC
        (Issuer_DER (Issuer_DER'First)'Address, size_t (Issuer_DER'Length),
         Leaf_DER (Leaf_DER'First)'Address, size_t (Leaf_DER'Length));
      if B_Perm < 0 then return; end if;

      NC_Eval_Count := NC_Eval_Count + 1;
      begin
         S_Perm := X509.Satisfies_Name_Constraints
           (LC, Leaf_DER, IC, Issuer_DER, Force_Check_CN => False);
      exception
         when E : others =>
            Record_Finding ("NC_SPARK_EXC_" & Ada.Exceptions.Exception_Name (E), Issuer_DER, Leaf_DER);
            return;
      end;

      if S_Perm and B_Perm = 0 then
         Record_Finding ("NC_SPARK_ALLOWS_BSSL_DENIES", Issuer_DER, Leaf_DER);
      elsif (not S_Perm) and B_Perm = 1 then
         Record_Finding ("NC_BSSL_ALLOWS_SPARK_DENIES", Issuer_DER, Leaf_DER);
      end if;
   end Eval_NC;

   ---------------------------------------------------------------------------
   --  Mode 5: Hostname / IP matching differential fuzzer
   ---------------------------------------------------------------------------

   Host_Eval_Count : Natural := 0;
   Host_Both_Match : Natural := 0;

   function Span_To_String (DER : X509.Byte_Seq; S : X509.Span) return String is
      L   : constant Natural := Natural (X509.Span_Length (S));
      Res : String (1 .. L);
   begin
      for I in 1 .. L loop
         Res (I) := Character'Val (DER (S.First + X509.N32 (I - 1)));
      end loop;
      return Res;
   end Span_To_String;

   function Mutate_Hostname (Base : String) return String is
      Op : constant Natural := Rand_Mod (18);
   begin
      if Base'Length = 0 then
         return "example.com";
      end if;
      case Op is
         when 0 => return Base;
         when 1 =>
            --  Uppercase toggle
            declare
               R : String := Base;
            begin
               for I in R'Range loop
                  if R (I) in 'a' .. 'z' then
                     R (I) := Character'Val (Character'Pos (R (I)) - 32);
                  elsif R (I) in 'A' .. 'Z' then
                     R (I) := Character'Val (Character'Pos (R (I)) + 32);
                  end if;
               end loop;
               return R;
            end;
         when 2 => return Base & ".";
         when 3 => return "." & Base;
         when 4 => return "sub." & Base;
         when 5 => return "a.b." & Base;
         when 6 =>
            --  If wildcard *.rest, test exact subdomain, multi-label, apex, and edge labels
            if Base'Length > 2 and then Base (Base'First) = '*' and then Base (Base'First + 1) = '.' then
               declare
                  Rest : constant String := Base (Base'First + 2 .. Base'Last);
                  Sub  : constant Natural := Rand_Mod (8);
               begin
                  case Sub is
                     when 0 => return "foo." & Rest;
                     when 1 => return "FOO." & Rest;
                     when 2 => return "a.b." & Rest;
                     when 3 => return Rest;
                     when 4 => return "." & Rest;
                     when 5 => return "xn--test." & Rest;
                     when 6 => return "foo." & Rest & ".";
                     when others => return "-bad." & Rest;
                  end case;
               end;
            else
               return "www." & Base;
            end if;
         when 7 =>
            --  Strip first label
            for I in Base'Range loop
               if Base (I) = '.' and then I < Base'Last then
                  return Base (I + 1 .. Base'Last);
               end if;
            end loop;
            return Base;
         when 8 => return Base & Character'Val (0) & ".evil.com";
         when 9 => return Base & " ";
         when 10 => return " " & Base;
         when 11 => return Base & "..";
         when 12 =>
            --  Mutate one character
            declare
               R : String := Base;
               P : constant Positive := R'First + Rand_Mod (R'Length);
               Chars : constant String := ".*-_:019aAzZ/% ";
            begin
               R (P) := Chars (1 + Rand_Mod (Chars'Length));
               return R;
            end;
         when 13 => return "127.0.0.1";
         when 14 => return "0127.0.0.1";
         when 15 => return "::1";
         when 16 => return "0:0:0:0:0:0:0:1";
         when others => return "::ffff:127.0.0.1";
      end case;
   end Mutate_Hostname;

   procedure Check_Host_Pair
     (DER  : X509.Byte_Seq;
      Cert : X509.Certificate;
      Host : String)
   is
      S_Match : Boolean;
      B_Match : int;
      Host_Arr : aliased char_array (0 .. Host'Length);
   begin
      if Host'Length > 512 then return; end if;
      for I in 0 .. Host'Length - 1 loop
         Host_Arr (size_t (I)) := char (Host (Host'First + I));
      end loop;
      Host_Arr (size_t (Host'Length)) := nul;

      B_Match := Bssl_Match_Hostname
        (DER (DER'First)'Address, size_t (DER'Length),
         Host_Arr (0)'Address, size_t (Host'Length),
         Never_Check_Subject => 0);
      if B_Match < 0 then return; end if;

      Host_Eval_Count := Host_Eval_Count + 1;
      begin
         S_Match := X509.Matches_Hostname (Cert, DER, Host);
      exception
         when E : others =>
            Record_Finding ("HOST_SPARK_EXC_" & Ada.Exceptions.Exception_Name (E), DER);
            return;
      end;

      if S_Match and B_Match = 1 then
         Host_Both_Match := Host_Both_Match + 1;
      elsif S_Match and B_Match = 0 then
         declare
            Has_Any_SAN : constant Boolean :=
              X509.SAN_Count (Cert) > 0 or else X509.IP_SAN_Count (Cert) > 0;
            Tag : constant String :=
              (if not Has_Any_SAN then "no_san_cn__"
               elsif Host'Length > 0 and then Host (Host'Last) = '.' then "trailing_dot__"
               elsif Host'Length > 0 and then (Host (Host'First) in '0' .. '9' or else Host (Host'First) = ':') then "ip_or_num__"
               else "dns__");
         begin
            Record_Finding ("HOST_SPARK_ACC_BSSL_REJ__" & Tag & Sanitize_Filename (Host), DER);
         end;
      elsif (not S_Match) and B_Match = 1 then
         declare
            Tag : constant String :=
              (if Host'Length > 0 and then Host (Host'Last) = '.' then "trailing_dot__"
               elsif Host'Length > 0 and then (Host (Host'First) in '0' .. '9' or else Host (Host'First) = ':') then "ip_or_num__"
               else "dns__");
         begin
            Record_Finding ("HOST_BSSL_ACC_SPARK_REJ__" & Tag & Sanitize_Filename (Host), DER);
         end;
      end if;
   end Check_Host_Pair;

   procedure Eval_Hostname_Cert (DER : X509.Byte_Seq; Extra_Probes : Natural) is
      Cert : X509.Certificate;
      OK   : Boolean;
      Now  : X509.Date_Time;
      Fixed_Hosts : constant array (1 .. 24) of Unbounded_String :=
        (To_Unbounded_String ("localhost"),
         To_Unbounded_String ("LOCALHOST"),
         To_Unbounded_String ("localhost."),
         To_Unbounded_String ("example.com"),
         To_Unbounded_String ("www.example.com"),
         To_Unbounded_String ("a.b.example.com"),
         To_Unbounded_String ("example.org"),
         To_Unbounded_String ("foo.example.org"),
         To_Unbounded_String ("*.example.com"),
         To_Unbounded_String ("foo..example.com"),
         To_Unbounded_String (""),
         To_Unbounded_String ("127.0.0.1"),
         To_Unbounded_String ("127.00.0.1"),
         To_Unbounded_String ("127.0.0.01"),
         To_Unbounded_String ("127.1"),
         To_Unbounded_String ("192.168.1.1"),
         To_Unbounded_String ("10.0.0.1"),
         To_Unbounded_String ("::1"),
         To_Unbounded_String ("0000:0000:0000:0000:0000:0000:0000:0001"),
         To_Unbounded_String ("::ffff:127.0.0.1"),
         To_Unbounded_String ("2001:db8::1"),
         To_Unbounded_String ("2001:0db8:0000:0000:0000:0000:0000:0001"),
         To_Unbounded_String ("2001:db8::1:2:3:4:5:6"),
         To_Unbounded_String ("[::1]"));
   begin
      X509.Parse (DER, Cert, OK);
      if not OK then return; end if;
      Now := X509.Not_Before (Cert);
      if not X509.Is_Structurally_Valid (Cert, Now) then return; end if;

      --  Probe fixed tricky hosts
      for H of Fixed_Hosts loop
         Check_Host_Pair (DER, Cert, To_String (H));
      end loop;

      --  Extract actual DNS SANs and CN, test exact + mutated variants
      for I in 1 .. X509.SAN_Count (Cert) loop
         declare
            S : constant String := Span_To_String (DER, X509.SAN_DNS (Cert, I));
         begin
            Check_Host_Pair (DER, Cert, S);
            for K in 1 .. Extra_Probes loop
               Check_Host_Pair (DER, Cert, Mutate_Hostname (S));
            end loop;
         end;
      end loop;

      if X509.Has_Subject_CN (Cert) then
         declare
            CN : constant String := Span_To_String (DER, X509.Subject_CN (Cert));
         begin
            Check_Host_Pair (DER, Cert, CN);
            for K in 1 .. Extra_Probes loop
               Check_Host_Pair (DER, Cert, Mutate_Hostname (CN));
            end loop;
         end;
      end if;

      --  Test formatted IP SANs if present
      for I in 1 .. X509.IP_SAN_Count (Cert) loop
         declare
            Sp : constant X509.Span := X509.IP_SAN (Cert, I);
         begin
            if X509.Span_Length (Sp) = 4 then
               declare
                  function B_Img (B : X509.Byte) return String is
                    (Ada.Strings.Fixed.Trim (Natural'Image (Natural (B)), Ada.Strings.Left));
                  IP4 : constant String :=
                    B_Img (DER (Sp.First)) & "." & B_Img (DER (Sp.First + 1)) & "." &
                    B_Img (DER (Sp.First + 2)) & "." & B_Img (DER (Sp.First + 3));
               begin
                  Check_Host_Pair (DER, Cert, IP4);
                  Check_Host_Pair (DER, Cert, "0" & IP4);
                  Check_Host_Pair (DER, Cert, "::ffff:" & IP4);
               end;
            end if;
         end;
      end loop;
   end Eval_Hostname_Cert;

   ---------------------------------------------------------------------------
   --  Mode 6: RFC 5280 §7.1 DN equality differential fuzzer
   ---------------------------------------------------------------------------

   DN_Eval_Count  : Natural := 0;
   DN_Both_Equal  : Natural := 0;

   procedure Eval_DN_Pair (A, B : X509.Byte_Seq) is
      SA : constant X509.Span := (First => 0, Last => A'Last, Present => True);
      SB : constant X509.Span := (First => 0, Last => B'Last, Present => True);
      B_Eq : int;
      S_Eq : Boolean;
   begin
      if A'Length = 0 or B'Length = 0 then return; end if;
      B_Eq := Bssl_Verify_Name_Match
        (A (A'First)'Address, size_t (A'Length),
         B (B'First)'Address, size_t (B'Length));
      if B_Eq < 0 then return; end if;

      DN_Eval_Count := DN_Eval_Count + 1;
      begin
         S_Eq := X509.DN_Spans_Equal (A, SA, B, SB);
      exception
         when E : others =>
            Record_Finding ("DN_SPARK_EXC_" & Ada.Exceptions.Exception_Name (E), A, B);
            return;
      end;

      if S_Eq and B_Eq = 1 then
         DN_Both_Equal := DN_Both_Equal + 1;
      elsif S_Eq and B_Eq = 0 then
         Record_Finding ("DN_SPARK_EQ_BSSL_NEQ", A, B);
      elsif (not S_Eq) and B_Eq = 1 then
         Record_Finding ("DN_BSSL_EQ_SPARK_NEQ", A, B);
      end if;
   end Eval_DN_Pair;

   procedure Mutate_DN (Buf : in out X509.Byte_Seq; Len : in out Natural) is
      Nodes      : Node_Array;
      Node_Count : Natural;
      Steps      : constant Natural := 1 + Rand_Mod (3);
   begin
      for Step in 1 .. Steps loop
         Scan_TLVs (Buf, Len, Nodes, Node_Count);
         exit when Node_Count = 0;
         declare
            Idx : constant Natural := 1 + Rand_Mod (Node_Count);
            N   : constant TLV_Node := Nodes (Idx);
            Op  : constant Natural := Rand_Mod (7);
         begin
            case Op is
               when 0 =>
                  --  Toggle ASCII case inside string value
                  if N.Tag in 16#0C# | 16#13# | 16#16# and then N.Content_Len > 0 then
                     for P in N.Content_Pos .. N.End_Pos - 1 loop
                        if Rand_Mod (2) = 0 then
                           if Buf (X509.N32 (P)) in 16#61# .. 16#7A# then
                              Buf (X509.N32 (P)) := Buf (X509.N32 (P)) - 32;
                           elsif Buf (X509.N32 (P)) in 16#41# .. 16#5A# then
                              Buf (X509.N32 (P)) := Buf (X509.N32 (P)) + 32;
                           end if;
                        end if;
                     end loop;
                  end if;
               when 1 =>
                  --  Swap string tag between UTF8String (0C), PrintableString (13), IA5String (16), T61 (14)
                  if N.Tag in 16#0C# | 16#13# | 16#16# | 16#14# then
                     declare
                        Tags : constant array (0 .. 3) of Unsigned_8 := (16#0C#, 16#13#, 16#16#, 16#14#);
                     begin
                        Buf (X509.N32 (N.Tag_Pos)) := Tags (Rand_Mod (4));
                     end;
                  end if;
               when 2 =>
                  --  Insert/duplicate spaces inside string value (leading, trailing, internal)
                  if N.Tag in 16#0C# | 16#13# | 16#16# and then N.Content_Len > 0
                    and then N.Content_Len + 2 < 120 and then Len + 2 <= Max_DER
                  then
                     declare
                        New_Val : X509.Byte_Seq (0 .. X509.N32 (N.Content_Len + 1));
                        Mode_WS : constant Natural := Rand_Mod (3);
                     begin
                        if Mode_WS = 0 then
                           New_Val (0) := 16#20#;
                           New_Val (1 .. X509.N32 (N.Content_Len)) :=
                             Buf (X509.N32 (N.Content_Pos) .. X509.N32 (N.End_Pos - 1));
                           New_Val (X509.N32 (N.Content_Len + 1)) := 16#20#;
                        elsif Mode_WS = 1 then
                           New_Val (0) := 16#20#;
                           New_Val (1) := 16#20#;
                           New_Val (2 .. X509.N32 (N.Content_Len + 1)) :=
                             Buf (X509.N32 (N.Content_Pos) .. X509.N32 (N.End_Pos - 1));
                        else
                           declare
                              Mid : constant Natural := N.Content_Len / 2;
                           begin
                              if Mid > 0 then
                                 New_Val (0 .. X509.N32 (Mid - 1)) :=
                                   Buf (X509.N32 (N.Content_Pos) .. X509.N32 (N.Content_Pos + Mid - 1));
                              end if;
                              New_Val (X509.N32 (Mid)) := 16#20#;
                              New_Val (X509.N32 (Mid + 1)) := 16#20#;
                              if Mid < N.Content_Len then
                                 New_Val (X509.N32 (Mid + 2) .. X509.N32 (N.Content_Len + 1)) :=
                                   Buf (X509.N32 (N.Content_Pos + Mid) .. X509.N32 (N.End_Pos - 1));
                              end if;
                           end;
                        end if;
                        Splice_And_Fix_Ancestors
                          (Buf, Len, Nodes, Idx, N.Content_Pos, N.End_Pos,
                           New_Val, Natural (New_Val'Length));
                     end;
                  end if;
               when 3 =>
                  --  Replace a byte with space/tab/control/non-ASCII
                  if N.Tag in 16#0C# | 16#13# | 16#16# and then N.Content_Len > 0 then
                     declare
                        P : constant Natural := N.Content_Pos + Rand_Mod (N.Content_Len);
                        Cs : constant array (0 .. 5) of Unsigned_8 :=
                          (16#20#, 16#09#, 16#0A#, 16#00#, 16#26#, 16#C3#);
                     begin
                        Buf (X509.N32 (P)) := Cs (Rand_Mod (6));
                     end;
                  end if;
               when 4 =>
                  --  Swap two adjacent top-level RDN SETs (or two ATVs inside a multi-valued SET)
                  if Node_Count >= 2 then
                     for A_I in 1 .. Node_Count - 1 loop
                        if Nodes (A_I).Parent = Nodes (A_I + 1).Parent
                          and then Nodes (A_I).End_Pos = Nodes (A_I + 1).Tag_Pos
                          and then Rand_Mod (3) = 0
                        then
                           declare
                              S1 : constant Natural := Nodes (A_I).Tag_Pos;
                              L1 : constant Natural := Nodes (A_I).End_Pos - S1;
                              S2 : constant Natural := Nodes (A_I + 1).Tag_Pos;
                              L2 : constant Natural := Nodes (A_I + 1).End_Pos - S2;
                              Tmp : X509.Byte_Seq (0 .. X509.N32 (L1 + L2 - 1));
                           begin
                              Tmp (0 .. X509.N32 (L2 - 1)) := Buf (X509.N32 (S2) .. X509.N32 (S2 + L2 - 1));
                              Tmp (X509.N32 (L2) .. X509.N32 (L1 + L2 - 1)) :=
                                Buf (X509.N32 (S1) .. X509.N32 (S1 + L1 - 1));
                              Buf (X509.N32 (S1) .. X509.N32 (S1 + L1 + L2 - 1)) := Tmp;
                              exit;
                           end;
                        end if;
                     end loop;
                  end if;
               when 5 =>
                  --  Convert ASCII string to BMPString (16#1E#) UTF-16BE
                  if N.Tag in 16#0C# | 16#13# | 16#16# and then N.Content_Len in 1 .. 40
                    and then Len + N.Content_Len <= Max_DER
                  then
                     declare
                        BMP : X509.Byte_Seq (0 .. X509.N32 (N.Content_Len * 2 - 1));
                     begin
                        for K in 0 .. N.Content_Len - 1 loop
                           BMP (X509.N32 (K * 2)) := 0;
                           BMP (X509.N32 (K * 2 + 1)) := Buf (X509.N32 (N.Content_Pos + K));
                        end loop;
                        Buf (X509.N32 (N.Tag_Pos)) := 16#1E#;
                        Splice_And_Fix_Ancestors
                          (Buf, Len, Nodes, Idx, N.Content_Pos, N.End_Pos,
                           BMP, Natural (BMP'Length));
                     end;
                  end if;
               when others =>
                  --  Bit flip
                  if N.Content_Len > 0 then
                     declare
                        P : constant Natural := N.Content_Pos + Rand_Mod (N.Content_Len);
                     begin
                        Buf (X509.N32 (P)) := Buf (X509.N32 (P)) xor Shift_Left (Unsigned_8 (1), Rand_Mod (8));
                     end;
                  end if;
            end case;
         end;
      end loop;
   end Mutate_DN;

   ---------------------------------------------------------------------------
   --  Mode 7: CRL serial lookup differential fuzzer
   ---------------------------------------------------------------------------

   CRL_Lookup_Eval_Count : Natural := 0;
   CRL_Lookup_Hits       : Natural := 0;

   procedure Probe_CRL_Serial
     (CRL_DER : X509.Byte_Seq;
      V       : X509.CRL.CRL_View;
      Serial  : X509.Byte_Seq)
   is
      Found      : Boolean;
      When_R     : X509.Date_Time;
      Has_R      : Boolean;
      Reason     : Natural;
      B_Res      : int;
   begin
      if Serial'Length = 0 or else Serial'Length > X509.CRL.Max_Serial_Bytes then
         return;
      end if;
      B_Res := Bssl_CRL_Lookup
        (CRL_DER (CRL_DER'First)'Address, size_t (CRL_DER'Length),
         Serial (Serial'First)'Address, size_t (Serial'Length));
      if B_Res < 0 then return; end if;

      CRL_Lookup_Eval_Count := CRL_Lookup_Eval_Count + 1;
      begin
         X509.CRL.Lookup (CRL_DER, V, Serial, Found, When_R, Has_R, Reason);
      exception
         when E : others =>
            Record_Finding ("CRLLOOKUP_SPARK_EXC_" & Ada.Exceptions.Exception_Name (E), CRL_DER, Serial);
            return;
      end;

      if Found and B_Res = 1 then
         CRL_Lookup_Hits := CRL_Lookup_Hits + 1;
      elsif Found and B_Res = 0 then
         Record_Finding ("CRLLOOKUP_SPARK_REVOKED_BSSL_GOOD", CRL_DER, Serial);
      elsif (not Found) and B_Res = 1 then
         Record_Finding ("CRLLOOKUP_BSSL_REVOKED_SPARK_GOOD", CRL_DER, Serial);
      end if;
   end Probe_CRL_Serial;

   procedure Eval_CRL_Lookup (CRL_DER : X509.Byte_Seq) is
      V  : X509.CRL.CRL_View;
      OK : Boolean;
      Nodes      : Node_Array;
      Node_Count : Natural;
      Probes : constant array (1 .. 6) of X509.Byte_Seq (0 .. 1) :=
        ((16#00#, 16#01#), (16#10#, 16#00#), (16#10#, 16#01#),
         (16#00#, 16#80#), (16#7F#, 16#FF#), (16#01#, 16#02#));
   begin
      X509.CRL.Parse (CRL_DER, V, OK);
      if not OK then return; end if;
      if X509.CRL.Has_Unknown_Critical_Extension (V)
        or else X509.CRL.Has_Bad_Extension (V)
        or else X509.CRL.Has_Critical_Entry_Extension (V)
      then
         return;
      end if;

      Probe_CRL_Serial (CRL_DER, V, (0 => 16#00#));
      Probe_CRL_Serial (CRL_DER, V, (0 => 16#01#));
      Probe_CRL_Serial (CRL_DER, V, (0 => 16#02#));
      for P of Probes loop
         Probe_CRL_Serial (CRL_DER, V, P);
      end loop;

      --  Extract every INTEGER TLV inside CRL and probe exact + off-by-one + leading-zero
      Scan_TLVs (CRL_DER, Natural (CRL_DER'Length), Nodes, Node_Count);
      for I in 1 .. Node_Count loop
         if Nodes (I).Tag = 16#02# and then Nodes (I).Content_Len in 1 .. X509.CRL.Max_Serial_Bytes then
            declare
               S : X509.Byte_Seq (0 .. X509.N32 (Nodes (I).Content_Len - 1)) :=
                 CRL_DER (X509.N32 (Nodes (I).Content_Pos) .. X509.N32 (Nodes (I).End_Pos - 1));
            begin
               Probe_CRL_Serial (CRL_DER, V, S);
               --  Off-by-one last byte
               S (S'Last) := S (S'Last) xor 16#01#;
               Probe_CRL_Serial (CRL_DER, V, S);
               --  Prepend leading 0x00 if room
               if S'Length < X509.CRL.Max_Serial_Bytes then
                  declare
                     S0 : X509.Byte_Seq (0 .. S'Last + 1);
                  begin
                     S0 (0) := 16#00#;
                     S0 (1 .. S0'Last) :=
                       CRL_DER (X509.N32 (Nodes (I).Content_Pos) .. X509.N32 (Nodes (I).End_Pos - 1));
                     Probe_CRL_Serial (CRL_DER, V, S0);
                  end;
               end if;
            end;
         end if;
      end loop;
   end Eval_CRL_Lookup;

   ---------------------------------------------------------------------------
   --  Mode 8: CRL DistributionPoint vs IDP matching differential fuzzer
   ---------------------------------------------------------------------------

   DP_Eval_Count  : Natural := 0;
   DP_Both_Match  : Natural := 0;

   procedure Eval_DP_Pair (Cert_DER, CRL_DER : X509.Byte_Seq) is
      Cert : X509.Certificate;
      CV   : X509.CRL.CRL_View;
      COK, VOK : Boolean;
      B_Res : int;
      S_Res : Boolean;
   begin
      X509.Parse (Cert_DER, Cert, COK);
      if not COK or else not X509.CRL_Distribution_Points (Cert).Present
        or else X509.Has_Bad_CRL_DP (Cert) or else X509.Has_Bad_DER (Cert)
      then
         return;
      end if;
      X509.CRL.Parse (CRL_DER, CV, VOK);
      if not VOK or else not X509.CRL.IDP_Has_Distribution_Point (CV) then
         return;
      end if;

      B_Res := Bssl_DP_Name_Matches
        (Cert_DER (Cert_DER'First)'Address, size_t (Cert_DER'Length),
         CRL_DER (CRL_DER'First)'Address, size_t (CRL_DER'Length));
      if B_Res < 0 then return; end if;

      DP_Eval_Count := DP_Eval_Count + 1;
      begin
         S_Res := X509.DER_Ext.DP_Name_Matches
           (Cert_DER    => Cert_DER,
            CRL_DP_Ext  => X509.CRL_Distribution_Points (Cert),
            Cert_Issuer => X509.Issuer_Raw (Cert),
            CRL_DER     => CRL_DER,
            IDP_DPN     => X509.CRL.IDP_Distribution_Point (CV),
            CRL_Issuer  => X509.CRL.Issuer_Raw (CV));
      exception
         when E : others =>
            Record_Finding ("DP_SPARK_EXC_" & Ada.Exceptions.Exception_Name (E), Cert_DER, CRL_DER);
            return;
      end;

      if S_Res and B_Res = 1 then
         DP_Both_Match := DP_Both_Match + 1;
      elsif S_Res and B_Res = 0 then
         Record_Finding ("DP_SPARK_MATCH_BSSL_NOMATCH", Cert_DER, CRL_DER);
      elsif (not S_Res) and B_Res = 1 then
         Record_Finding ("DP_BSSL_MATCH_SPARK_NOMATCH", Cert_DER, CRL_DER);
      end if;
   end Eval_DP_Pair;

   ---------------------------------------------------------------------------
   --  Main driver
   ---------------------------------------------------------------------------

   Mode       : Unbounded_String;
   Seed_Dir   : Unbounded_String;
   Leaf_Dir   : Unbounded_String;
   Iterations : Natural := 20_000;
   Seeds      : Seed_List;
   Seed_Count : Natural := 0;
   Leaves     : Seed_List;
   Leaf_Count : Natural := 0;
   Work       : X509.Byte_Seq (0 .. Max_DER - 1);
   Work2      : X509.Byte_Seq (0 .. Max_DER - 1);
begin
   if Ada.Command_Line.Argument_Count < 4 then
      Put_Line ("Usage: diff_fuzz_x509 <cert|crl|ocsp|nc|hostname|dn_equal|crl_lookup|crl_dp_match> <seed_dir> <iters> <findings_dir> [<dir2>]");
      return;
   end if;

   Mode         := To_Unbounded_String (Ada.Command_Line.Argument (1));
   Seed_Dir     := To_Unbounded_String (Ada.Command_Line.Argument (2));
   Iterations   := Natural'Value (Ada.Command_Line.Argument (3));
   Findings_Dir := To_Unbounded_String (Ada.Command_Line.Argument (4));
   if Ada.Command_Line.Argument_Count >= 5 then
      Leaf_Dir := To_Unbounded_String (Ada.Command_Line.Argument (5));
   end if;

   if not Ada.Directories.Exists (To_String (Findings_Dir)) then
      Ada.Directories.Create_Path (To_String (Findings_Dir));
   end if;

   Load_Seeds (To_String (Seed_Dir), Seeds, Seed_Count);
   Put_Line ("[" & To_String (Mode) & "] Loaded" & Seed_Count'Image & " seeds.");
   if Seed_Count = 0 then
      Put_Line ("No seeds found.");
      return;
   end if;

   if To_String (Mode) = "nc" then
      Load_Seeds (To_String (Leaf_Dir), Leaves, Leaf_Count);
      Put_Line ("[nc] Loaded" & Leaf_Count'Image & " leaf seeds.");
      if Leaf_Count = 0 then return; end if;

      --  Phase 1: direct pairs of unmutated CA/leaf seeds
      for I in 1 .. Natural'Min (Seed_Count, 200) loop
         for J in 1 .. Natural'Min (Leaf_Count, 200) loop
            Eval_NC (Seeds (I).Data.all, Leaves (J).Data.all);
         end loop;
      end loop;

      --  Phase 2: mutated CA / mutated leaf pairs
      for Iter in 1 .. Iterations loop
         declare
            SI   : constant Natural := 1 + Rand_Mod (Seed_Count);
            LI   : constant Natural := 1 + Rand_Mod (Leaf_Count);
            ILen : Natural := Natural (Seeds (SI).Data'Length);
            LLen : Natural := Natural (Leaves (LI).Data'Length);
         begin
            Work (0 .. X509.N32 (ILen - 1)) := Seeds (SI).Data.all;
            Work2 (0 .. X509.N32 (LLen - 1)) := Leaves (LI).Data.all;
            if Rand_Mod (2) = 0 then
               Mutate_DER (Work, ILen);
            else
               Mutate_DER (Work2, LLen);
            end if;
            Eval_NC (Work (0 .. X509.N32 (ILen - 1)), Work2 (0 .. X509.N32 (LLen - 1)));
         end;
      end loop;
      Put_Line ("[nc] Evaluated" & NC_Eval_Count'Image & " valid CA+leaf pairs.");
   elsif To_String (Mode) = "hostname" then
      --  Phase 1: sweep all unmutated seed certs with fixed + extracted hosts
      for I in 1 .. Seed_Count loop
         Eval_Hostname_Cert (Seeds (I).Data.all, Extra_Probes => 4);
      end loop;
      --  Phase 2: fuzz mutated certs + mutated hostnames
      for Iter in 1 .. Iterations loop
         declare
            SI   : constant Natural := 1 + Rand_Mod (Seed_Count);
            WLen : Natural := Natural (Seeds (SI).Data'Length);
         begin
            Work (0 .. X509.N32 (WLen - 1)) := Seeds (SI).Data.all;
            if Rand_Mod (3) = 0 then
               Mutate_DER (Work, WLen);
            end if;
            Eval_Hostname_Cert (Work (0 .. X509.N32 (WLen - 1)), Extra_Probes => 2);
         end;
      end loop;
      Put_Line ("[hostname] Evaluated" & Host_Eval_Count'Image &
                " (cert, host) checks (both-match:" & Host_Both_Match'Image & ").");
   elsif To_String (Mode) = "dn_equal" then
      --  Extract all Issuer/Subject raw RDN sequences from cert seeds
      declare
         DNs      : Seed_List;
         DN_Count : Natural := 0;
         procedure Add_DN (DER : X509.Byte_Seq; S : X509.Span) is
            L : constant X509.N32 := X509.Span_Length (S);
         begin
            if S.Present and then L > 0 and then L <= Max_DER and then DN_Count < Max_Seeds then
               DN_Count := DN_Count + 1;
               DNs (DN_Count).Data := new X509.Byte_Seq (0 .. L - 1);
               DNs (DN_Count).Data.all := DER (S.First .. S.Last);
            end if;
         end Add_DN;
      begin
         for I in 1 .. Seed_Count loop
            declare
               C  : X509.Certificate;
               OK : Boolean;
            begin
               X509.Parse (Seeds (I).Data.all, C, OK);
               if OK then
                  Add_DN (Seeds (I).Data.all, X509.Issuer_Raw (C));
                  Add_DN (Seeds (I).Data.all, X509.Subject_Raw (C));
               end if;
            end;
         end loop;
         Put_Line ("[dn_equal] Extracted" & DN_Count'Image & " RDN sequences.");
         if DN_Count > 0 then
            --  Phase 1: direct comparisons of extracted DNs (self + random pairs)
            for I in 1 .. DN_Count loop
               Eval_DN_Pair (DNs (I).Data.all, DNs (I).Data.all);
            end loop;
            --  Phase 2: mutated DN vs original DN & cross-pairs
            for Iter in 1 .. Iterations loop
               declare
                  I1 : constant Natural := 1 + Rand_Mod (DN_Count);
                  L1 : Natural := Natural (DNs (I1).Data'Length);
               begin
                  Work (0 .. X509.N32 (L1 - 1)) := DNs (I1).Data.all;
                  if Rand_Mod (4) = 0 then
                     declare
                        I2 : constant Natural := 1 + Rand_Mod (DN_Count);
                        L2 : Natural := Natural (DNs (I2).Data'Length);
                     begin
                        Work2 (0 .. X509.N32 (L2 - 1)) := DNs (I2).Data.all;
                        if Rand_Mod (2) = 0 then Mutate_DN (Work2, L2); end if;
                        Eval_DN_Pair (Work (0 .. X509.N32 (L1 - 1)), Work2 (0 .. X509.N32 (L2 - 1)));
                     end;
                  else
                     --  Same DN with DN-specific semantic mutation (case/WS/tag/BMP/RDN-swap)
                     Work2 (0 .. X509.N32 (L1 - 1)) := DNs (I1).Data.all;
                     declare
                        L2 : Natural := L1;
                     begin
                        Mutate_DN (Work2, L2);
                        Eval_DN_Pair (Work (0 .. X509.N32 (L1 - 1)), Work2 (0 .. X509.N32 (L2 - 1)));
                     end;
                  end if;
               end;
            end loop;
         end if;
         Put_Line ("[dn_equal] Evaluated" & DN_Eval_Count'Image &
                   " DN pairs (both-equal:" & DN_Both_Equal'Image & ").");
      end;
   elsif To_String (Mode) = "crl_lookup" then
      for I in 1 .. Seed_Count loop
         Eval_CRL_Lookup (Seeds (I).Data.all);
      end loop;
      for Iter in 1 .. Iterations loop
         declare
            SI   : constant Natural := 1 + Rand_Mod (Seed_Count);
            WLen : Natural := Natural (Seeds (SI).Data'Length);
         begin
            Work (0 .. X509.N32 (WLen - 1)) := Seeds (SI).Data.all;
            Mutate_DER (Work, WLen);
            Eval_CRL_Lookup (Work (0 .. X509.N32 (WLen - 1)));
         end;
      end loop;
      Put_Line ("[crl_lookup] Evaluated" & CRL_Lookup_Eval_Count'Image &
                " serial lookups (both-revoked:" & CRL_Lookup_Hits'Image & ").");
   elsif To_String (Mode) = "crl_dp_match" then
      Load_Seeds (To_String (Leaf_Dir), Leaves, Leaf_Count);
      Put_Line ("[crl_dp_match] Loaded" & Leaf_Count'Image & " CRL seeds.");
      if Leaf_Count = 0 then return; end if;
      --  Filter certs with CRL_DP and CRLs with IDP_DP
      declare
         DP_Certs : Seed_List;
         DPC_Num  : Natural := 0;
         IDP_CRLs : Seed_List;
         IDP_Num  : Natural := 0;
      begin
         for I in 1 .. Seed_Count loop
            declare
               C  : X509.Certificate;
               OK : Boolean;
            begin
               X509.Parse (Seeds (I).Data.all, C, OK);
               if OK and then X509.CRL_Distribution_Points (C).Present and then DPC_Num < Max_Seeds then
                  DPC_Num := DPC_Num + 1;
                  DP_Certs (DPC_Num) := Seeds (I);
               end if;
            end;
         end loop;
         for J in 1 .. Leaf_Count loop
            declare
               CV : X509.CRL.CRL_View;
               OK : Boolean;
            begin
               X509.CRL.Parse (Leaves (J).Data.all, CV, OK);
               if OK and then X509.CRL.IDP_Has_Distribution_Point (CV) and then IDP_Num < Max_Seeds then
                  IDP_Num := IDP_Num + 1;
                  IDP_CRLs (IDP_Num) := Leaves (J);
               end if;
            end;
         end loop;
         Put_Line ("[crl_dp_match] Filtered" & DPC_Num'Image & " DP certs x" & IDP_Num'Image & " IDP CRLs.");
         --  Phase 1: all pairs of real DP certs x IDP CRLs
         for I in 1 .. DPC_Num loop
            for J in 1 .. IDP_Num loop
               Eval_DP_Pair (DP_Certs (I).Data.all, IDP_CRLs (J).Data.all);
            end loop;
         end loop;
         --  Phase 2: mutated pairs
         if DPC_Num > 0 and IDP_Num > 0 then
            for Iter in 1 .. Iterations loop
               declare
                  CI   : constant Natural := 1 + Rand_Mod (DPC_Num);
                  RI   : constant Natural := 1 + Rand_Mod (IDP_Num);
                  CLen : Natural := Natural (DP_Certs (CI).Data'Length);
                  RLen : Natural := Natural (IDP_CRLs (RI).Data'Length);
               begin
                  Work (0 .. X509.N32 (CLen - 1)) := DP_Certs (CI).Data.all;
                  Work2 (0 .. X509.N32 (RLen - 1)) := IDP_CRLs (RI).Data.all;
                  if Rand_Mod (2) = 0 then
                     Mutate_DER (Work, CLen);
                  else
                     Mutate_DER (Work2, RLen);
                  end if;
                  Eval_DP_Pair (Work (0 .. X509.N32 (CLen - 1)), Work2 (0 .. X509.N32 (RLen - 1)));
               end;
            end loop;
         end if;
         Put_Line ("[crl_dp_match] Evaluated" & DP_Eval_Count'Image &
                   " (cert DP, CRL IDP) pairs (both-match:" & DP_Both_Match'Image & ").");
      end;
   else
      --  Phase 1: unmutated corpus sweep (checks all real/testdata seeds directly!)
      for I in 1 .. Seed_Count loop
         if To_String (Mode) = "cert" then
            Eval_Cert (Seeds (I).Data.all);
         elsif To_String (Mode) = "crl" then
            Eval_CRL (Seeds (I).Data.all);
         elsif To_String (Mode) = "ocsp" then
            Eval_OCSP (Seeds (I).Data.all);
         end if;
      end loop;

      --  Phase 2: structure-aware + raw mutation fuzzing
      for Iter in 1 .. Iterations loop
         declare
            SI   : constant Natural := 1 + Rand_Mod (Seed_Count);
            WLen : Natural := Natural (Seeds (SI).Data'Length);
         begin
            Work (0 .. X509.N32 (WLen - 1)) := Seeds (SI).Data.all;
            Mutate_DER (Work, WLen);
            if To_String (Mode) = "cert" then
               Eval_Cert (Work (0 .. X509.N32 (WLen - 1)));
            elsif To_String (Mode) = "crl" then
               Eval_CRL (Work (0 .. X509.N32 (WLen - 1)));
            elsif To_String (Mode) = "ocsp" then
               Eval_OCSP (Work (0 .. X509.N32 (WLen - 1)));
            end if;
         end;
      end loop;

      if To_String (Mode) = "cert" then
         Put_Line ("[cert] Evaluated" & Cert_Eval_Count'Image &
                   " inputs (both-valid:" & Cert_Both_Valid'Image & ").");
      elsif To_String (Mode) = "crl" then
         Put_Line ("[crl] Evaluated" & CRL_Eval_Count'Image &
                   " inputs (both-valid:" & CRL_Both_Valid'Image & ").");
      elsif To_String (Mode) = "ocsp" then
         Put_Line ("[ocsp] Evaluated" & OCSP_Eval_Count'Image &
                   " inputs (both-valid:" & OCSP_Both_Valid'Image & ").");
      end if;
   end if;

   Put_Line ("=== Unique Divergence Buckets:" & Bucket_Count'Image & " ===");
   for I in 1 .. Bucket_Count loop
      Put_Line ("  [" & Ada.Strings.Fixed.Trim (Natural'Image (Buckets (I).Count), Ada.Strings.Left) &
                "x] " & To_String (Buckets (I).Key) &
                "  -> " & To_String (Buckets (I).Sample_FN));
   end loop;
end Diff_Fuzz_X509;

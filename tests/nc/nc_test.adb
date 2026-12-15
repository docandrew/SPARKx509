--  Name-constraint regression tests. Driven by run.sh, which generates
--  the fixtures; argument 1 is the fixture directory.

with Ada.Command_Line;
with Ada.Streams;
with Ada.Streams.Stream_IO;
with Ada.Text_IO;
with X509;

procedure NC_Test is
   package CLI renames Ada.Command_Line;
   package SIO renames Ada.Streams.Stream_IO;
   use type X509.N32;
   use type X509.Byte;
   use type Ada.Streams.Stream_Element_Offset;

   Failures : Natural := 0;
   Total    : Natural := 0;

   procedure Check (Condition : Boolean; Name : String) is
   begin
      Total := Total + 1;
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
            DER (I) := X509.Byte
              (Raw (Ada.Streams.Stream_Element_Offset (I) + 1));
         end loop;
         return DER;
      end;
   end Load_DER;

   Dir : constant String := CLI.Argument (1);

   --  Expected verdict of Satisfies_Name_Constraints (Leaf under CA).
   procedure Case_NC (Leaf, CA : String; Expect : Boolean; Why : String) is
      CA_DER   : constant X509.Byte_Seq := Load_DER (Dir & "/" & CA & ".der");
      Leaf_DER : constant X509.Byte_Seq := Load_DER (Dir & "/" & Leaf & ".der");
      CA_Cert, Leaf_Cert : X509.Certificate;
      OK1, OK2 : Boolean;
   begin
      X509.Parse (CA_DER, CA_Cert, OK1);
      X509.Parse (Leaf_DER, Leaf_Cert, OK2);
      Check (OK1 and OK2, Leaf & "/" & CA & " parses");
      if OK1 and OK2 then
         Check (X509.Satisfies_Name_Constraints
                  (Leaf_Cert, Leaf_DER, CA_Cert, CA_DER) = Expect,
                Leaf & " under " & CA & ": " & Why);
      end if;
   end Case_NC;

   --  Malformed subtree: flip the first GeneralSubtree SEQUENCE tag in
   --  the CA's permitted subtrees to a non-SEQUENCE. A walker that stops
   --  silently would then see "no constraints" (fail-open); the
   --  certificate must be rejected instead.
   procedure Case_Malformed (Leaf, CA : String) is
      CA_DER   : X509.Byte_Seq := Load_DER (Dir & "/" & CA & ".der");
      Leaf_DER : constant X509.Byte_Seq := Load_DER (Dir & "/" & Leaf & ".der");
      CA_Cert, Leaf_Cert : X509.Certificate;
      OK1, OK2 : Boolean;
      Patched  : Boolean := False;
   begin
      --  Find "30 LL 82 ..": a GeneralSubtree SEQUENCE whose base is a
      --  dNSName, and turn the SEQUENCE tag into SET (0x31).
      for I in CA_DER'First .. CA_DER'Last - 2 loop
         if not Patched and then CA_DER (I) = 16#30#
           and then CA_DER (I + 2) = 16#82#
         then
            CA_DER (I) := 16#31#;
            Patched := True;
         end if;
      end loop;
      Check (Patched, CA & ": found a dNSName GeneralSubtree to corrupt");
      X509.Parse (CA_DER, CA_Cert, OK1);
      X509.Parse (Leaf_DER, Leaf_Cert, OK2);
      if not OK1 then
         Check (True, CA & " (corrupted): parser rejects the certificate outright");
      elsif OK2 then
         Check (not X509.Satisfies_Name_Constraints
                      (Leaf_Cert, Leaf_DER, CA_Cert, CA_DER),
                Leaf & " under corrupted " & CA & ": undecodable subtrees reject");
      end if;
   end Case_Malformed;

   --  Locate the start of the NameConstraints extnValue OCTET STRING content
   --  (immediately after OID 2.5.29.30 + optional critical BOOLEAN + 04 <len>).
   procedure Find_NC_Value
     (DER       : in     X509.Byte_Seq;
      Val_Start :    out X509.N32;
      Val_Len   :    out X509.N32;
      Found     :    out Boolean)
   is
      P : X509.N32;
   begin
      Val_Start := 0;
      Val_Len   := 0;
      Found     := False;
      --  OID 2.5.29.30 = 06 03 55 1D 1E
      for I in DER'First .. DER'Last - 10 loop
         if DER (I) = 16#06#
           and then DER (I + 1) = 16#03#
           and then DER (I + 2) = 16#55#
           and then DER (I + 3) = 16#1D#
           and then DER (I + 4) = 16#1E#
         then
            P := I + 5;
            --  Skip critical BOOLEAN (01 01 FF) if present
            if P + 2 <= DER'Last and then DER (P) = 16#01# and then DER (P + 1) = 16#01# then
               P := P + 3;
            end if;
            if P + 2 <= DER'Last and then DER (P) = 16#04# then
               P := P + 1;
               if DER (P) < 16#80# then
                  Val_Len   := X509.N32 (DER (P));
                  Val_Start := P + 1;
                  Found     := True;
                  return;
               elsif DER (P) = 16#81# and then P + 1 <= DER'Last then
                  Val_Len   := X509.N32 (DER (P + 1));
                  Val_Start := P + 2;
                  Found     := True;
                  return;
               end if;
            end if;
         end if;
      end loop;
   end Find_NC_Value;

   --  X509-H1 (1): NameConstraints extnValue outer tag is not SEQUENCE (0x30).
   --  Must fail structural validation AND fail closed in Satisfies_Name_Constraints.
   procedure Case_NC_Non_Sequence (Leaf, CA : String) is
      CA_DER    : X509.Byte_Seq := Load_DER (Dir & "/" & CA & ".der");
      Leaf_DER  : constant X509.Byte_Seq := Load_DER (Dir & "/" & Leaf & ".der");
      Val_Start : X509.N32;
      Val_Len   : X509.N32;
      Found     : Boolean;
      CA_Cert, Leaf_Cert : X509.Certificate;
      OK1, OK2  : Boolean;
   begin
      Find_NC_Value (CA_DER, Val_Start, Val_Len, Found);
      Check (Found and then CA_DER (Val_Start) = 16#30#,
             CA & ": located NameConstraints outer SEQUENCE");
      if not Found then
         return;
      end if;
      --  Flip outer NameConstraints SEQUENCE tag (0x30) to SET (0x31).
      CA_DER (Val_Start) := 16#31#;
      X509.Parse (CA_DER, CA_Cert, OK1);
      X509.Parse (Leaf_DER, Leaf_Cert, OK2);
      Check (OK2, Leaf & " parses for non-SEQUENCE NC test");
      if not OK1 then
         Check (True, CA & " (non-SEQUENCE NC): rejected at parse");
         Check (True, Leaf & " under non-SEQUENCE NC: rejected at parse");
      else
         Check (not X509.Is_Structurally_Valid (CA_Cert, X509.Not_Before (CA_Cert)),
                CA & " (non-SEQUENCE NC): Is_Structurally_Valid rejects");
         Check (not X509.Satisfies_Name_Constraints
                      (Leaf_Cert, Leaf_DER, CA_Cert, CA_DER),
                Leaf & " under non-SEQUENCE NC: Satisfies_Name_Constraints fails closed");
      end if;
   end Case_NC_Non_Sequence;

   --  X509-H1 (2): NameConstraints has [1] excludedSubtrees BEFORE [0] permittedSubtrees.
   --  Must fail structural validation AND never silently drop permittedSubtrees.
   procedure Case_NC_Reordered (Leaf, CA : String) is
      CA_DER    : X509.Byte_Seq := Load_DER (Dir & "/" & CA & ".der");
      Leaf_DER  : constant X509.Byte_Seq := Load_DER (Dir & "/" & Leaf & ".der");
      Val_Start : X509.N32;
      Val_Len   : X509.N32;
      Found     : Boolean;
      CA_Cert, Leaf_Cert : X509.Certificate;
      OK1, OK2  : Boolean;
      Seq_Start : X509.N32;
      A0_Start  : X509.N32;
      A0_Total  : X509.N32;
      A1_Start  : X509.N32;
      A1_Total  : X509.N32;
   begin
      Find_NC_Value (CA_DER, Val_Start, Val_Len, Found);
      Check (Found and then CA_DER (Val_Start) = 16#30# and then CA_DER (Val_Start + 1) < 16#80#,
             CA & ": located short-form NameConstraints SEQUENCE for reorder");
      if not Found then
         return;
      end if;
      Seq_Start := Val_Start + 2;
      A0_Start  := Seq_Start;
      A0_Total  := 2 + X509.N32 (CA_DER (A0_Start + 1));
      A1_Start  := A0_Start + A0_Total;
      A1_Total  := 2 + X509.N32 (CA_DER (A1_Start + 1));
      Check (CA_DER (A0_Start) = 16#A0# and then CA_DER (A1_Start) = 16#A1#,
             CA & ": has [0] permitted followed by [1] excluded");
      --  Swap [0] and [1] in place so [1] precedes [0].
      declare
         Tmp : X509.Byte_Seq (0 .. A0_Total + A1_Total - 1);
      begin
         for I in X509.N32 range 0 .. A1_Total - 1 loop
            Tmp (I) := CA_DER (A1_Start + I);
         end loop;
         for I in X509.N32 range 0 .. A0_Total - 1 loop
            Tmp (A1_Total + I) := CA_DER (A0_Start + I);
         end loop;
         for I in Tmp'Range loop
            CA_DER (Seq_Start + I) := Tmp (I);
         end loop;
      end;
      X509.Parse (CA_DER, CA_Cert, OK1);
      X509.Parse (Leaf_DER, Leaf_Cert, OK2);
      Check (OK2, Leaf & " parses for reordered NC test");
      if not OK1 then
         Check (True, CA & " (reordered NC): rejected at parse");
         Check (True, Leaf & " under reordered NC: rejected at parse");
      else
         Check (not X509.Is_Structurally_Valid (CA_Cert, X509.Not_Before (CA_Cert)),
                CA & " (reordered NC): Is_Structurally_Valid rejects");
         Check (not X509.Satisfies_Name_Constraints
                      (Leaf_Cert, Leaf_DER, CA_Cert, CA_DER),
                Leaf & " under reordered NC: permittedSubtrees not silently dropped");
      end if;
   end Case_NC_Reordered;

   --  X509-H1 (3): Unknown trailing tag (0xA2) after [0] inside NameConstraints.
   procedure Case_NC_Trailing_Tag (CA : String) is
      CA_DER    : X509.Byte_Seq := Load_DER (Dir & "/" & CA & ".der");
      Val_Start : X509.N32;
      Val_Len   : X509.N32;
      Found     : Boolean;
      CA_Cert   : X509.Certificate;
      OK1       : Boolean;
      A0_Start  : X509.N32;
      A0_Total  : X509.N32;
      A1_Start  : X509.N32;
   begin
      Find_NC_Value (CA_DER, Val_Start, Val_Len, Found);
      if not Found then
         Check (False, CA & ": locate NC for trailing tag test");
         return;
      end if;
      A0_Start := Val_Start + 2;
      A0_Total := 2 + X509.N32 (CA_DER (A0_Start + 1));
      A1_Start := A0_Start + A0_Total;
      --  Turn [1] excludedSubtrees into bogus tag [2] (0xA2).
      CA_DER (A1_Start) := 16#A2#;
      X509.Parse (CA_DER, CA_Cert, OK1);
      if not OK1 then
         Check (True, CA & " (unknown [2] in NC): rejected at parse");
      else
         Check (not X509.Is_Structurally_Valid (CA_Cert, X509.Not_Before (CA_Cert)),
                CA & " (unknown [2] in NC): Is_Structurally_Valid rejects trailing tag");
      end if;
   end Case_NC_Trailing_Tag;

   --  X509-H5: Excluded URI and rfc822Name NameConstraints must fail closed
   --  on hostless/malformed/trailing-dot/scheme-smuggled URIs, malformed
   --  emails, and empty URI/email constraints.
   procedure Test_IA5_NC_Fail_Closed is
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

      function Str_Bytes (S : String) return X509.Byte_Seq is
         R : X509.Byte_Seq (0 .. X509.N32 (S'Length) - 1);
      begin
         for I in S'Range loop
            R (X509.N32 (I - S'First)) := X509.Byte (Character'Pos (S (I)));
         end loop;
         return R;
      end Str_Bytes;

      --  Minimal cert with custom extension list
      function Make_Cert (Exts_Inner : X509.Byte_Seq) return X509.Byte_Seq is
         Ver     : constant X509.Byte_Seq := (16#A0#, 16#03#, 16#02#, 16#01#, 16#02#);
         Ser     : constant X509.Byte_Seq := (16#02#, 16#01#, 16#01#);
         Sig_Alg : constant X509.Byte_Seq :=
           TLV (16#30#, (16#06#, 16#08#, 16#2A#, 16#86#, 16#48#, 16#CE#, 16#3D#, 16#04#, 16#03#, 16#02#));
         DN      : constant X509.Byte_Seq :=
           TLV (16#30#, TLV (16#31#, TLV (16#30#,
                  (16#06#, 16#03#, 16#55#, 16#04#, 16#03#,
                   16#13#, 16#04#, 16#54#, 16#65#, 16#73#, 16#74#))));
         T1      : constant X509.Byte_Seq :=
           (16#17#, 16#0D#,
            16#32#, 16#36#, 16#30#, 16#31#, 16#30#, 16#31#,
            16#30#, 16#30#, 16#30#, 16#30#, 16#30#, 16#30#, 16#5A#);
         T2      : constant X509.Byte_Seq :=
           (16#17#, 16#0D#,
            16#32#, 16#37#, 16#30#, 16#31#, 16#30#, 16#31#,
            16#30#, 16#30#, 16#30#, 16#30#, 16#30#, 16#30#, 16#5A#);
         Val     : constant X509.Byte_Seq := TLV (16#30#, T1 & T2);
         SPKI_Alg : constant X509.Byte_Seq :=
           TLV (16#30#,
                (16#06#, 16#07#, 16#2A#, 16#86#, 16#48#, 16#CE#, 16#3D#, 16#02#, 16#01#,
                 16#06#, 16#08#, 16#2A#, 16#86#, 16#48#, 16#CE#, 16#3D#, 16#03#, 16#01#, 16#07#));
         EC_Pt   : constant X509.Byte_Seq (0 .. 65) := (0 => 16#00#, 1 => 16#04#, others => 16#11#);
         SPKI    : constant X509.Byte_Seq := TLV (16#30#, SPKI_Alg & TLV (16#03#, EC_Pt));
         Exts    : constant X509.Byte_Seq := TLV (16#A3#, TLV (16#30#, Exts_Inner));
         TBS     : constant X509.Byte_Seq :=
           TLV (16#30#, Ver & Ser & Sig_Alg & DN & Val & DN & SPKI & Exts);
         Sig_BS  : constant X509.Byte_Seq := (16#03#, 16#05#, 16#00#, 16#01#, 16#02#, 16#03#, 16#04#);
      begin
         return TLV (16#30#, TBS & Sig_Alg & Sig_BS);
      end Make_Cert;

      function Make_CA_Excl (GN_Tag : X509.Byte; Constraint : String) return X509.Byte_Seq is
         BC_Ext : constant X509.Byte_Seq :=
           TLV (16#30#,
                (16#06#, 16#03#, 16#55#, 16#1D#, 16#13#,
                 16#01#, 16#01#, 16#FF#,
                 16#04#, 16#05#, 16#30#, 16#03#, 16#01#, 16#01#, 16#FF#));
         Base   : constant X509.Byte_Seq :=
           (if Constraint'Length = 0 then (GN_Tag, 16#00#)
            else TLV (GN_Tag, Str_Bytes (Constraint)));
         NC_Val : constant X509.Byte_Seq := TLV (16#30#, TLV (16#A1#, TLV (16#30#, Base)));
         NC_Ext : constant X509.Byte_Seq :=
           TLV (16#30#,
                (16#06#, 16#03#, 16#55#, 16#1D#, 16#1E#,
                 16#01#, 16#01#, 16#FF#) & TLV (16#04#, NC_Val));
      begin
         return Make_Cert (BC_Ext & NC_Ext);
      end Make_CA_Excl;

      function Make_Leaf_SAN (GN_Tag : X509.Byte; Value : String) return X509.Byte_Seq is
         SAN_Val : constant X509.Byte_Seq := TLV (16#30#, TLV (GN_Tag, Str_Bytes (Value)));
         SAN_Ext : constant X509.Byte_Seq :=
           TLV (16#30#,
                (16#06#, 16#03#, 16#55#, 16#1D#, 16#11#) & TLV (16#04#, SAN_Val));
      begin
         return Make_Cert (SAN_Ext);
      end Make_Leaf_SAN;

      procedure Check_IA5
        (Label      : String;
         CA_DER     : X509.Byte_Seq;
         Leaf_DER   : X509.Byte_Seq;
         Expect_Sat : Boolean)
      is
         CA_C, Leaf_C : X509.Certificate;
         OK1, OK2     : Boolean;
      begin
         X509.Parse (CA_DER, CA_C, OK1);
         X509.Parse (Leaf_DER, Leaf_C, OK2);
         Check (OK1 and OK2, Label & " (parses)");
         if OK1 and OK2 then
            Check (X509.Satisfies_Name_Constraints (Leaf_C, Leaf_DER, CA_C, CA_DER) = Expect_Sat,
                   Label);
         end if;
      end Check_IA5;

      CA_URI_Excl   : constant X509.Byte_Seq := Make_CA_Excl (16#86#, ".example.com");
      CA_URI_Empty  : constant X509.Byte_Seq := Make_CA_Excl (16#86#, "");
      CA_Mail_Excl  : constant X509.Byte_Seq := Make_CA_Excl (16#81#, ".example.com");
   begin
      Check_IA5 ("X509-H5 baseline: non-excluded URI allowed",
                 CA_URI_Excl, Make_Leaf_SAN (16#86#, "https://good.other.org/a"), True);
      Check_IA5 ("X509-H5 baseline: excluded URI rejected",
                 CA_URI_Excl, Make_Leaf_SAN (16#86#, "https://bad.example.com/a"), False);
      Check_IA5 ("X509-H5: hostless URI (http:///foo) fails closed under excluded URI NC",
                 CA_URI_Excl, Make_Leaf_SAN (16#86#, "http:///foo"), False);
      Check_IA5 ("X509-H5: empty-host URI (http://:80/foo) fails closed under excluded URI NC",
                 CA_URI_Excl, Make_Leaf_SAN (16#86#, "http://:80/foo"), False);
      Check_IA5 ("X509-H5: scheme-smuggled URI (a//b://bad.example.com/) fails closed",
                 CA_URI_Excl, Make_Leaf_SAN (16#86#, "a//b://bad.example.com/"), False);
      Check_IA5 ("X509-H5: trailing-dot URI (https://bad.example.com./) fails closed",
                 CA_URI_Excl, Make_Leaf_SAN (16#86#, "https://bad.example.com./"), False);
      Check_IA5 ("X509-H5: bracketed IPv6 URI fails closed under excluded URI NC",
                 CA_URI_Excl, Make_Leaf_SAN (16#86#, "https://[2001:db8::1]/"), False);
      Check_IA5 ("X509-H5: malformed email (user@) fails closed under excluded rfc822 NC",
                 CA_Mail_Excl, Make_Leaf_SAN (16#81#, "user@"), False);
      Check_IA5 ("X509-H5: trailing-dot email fails closed under excluded rfc822 NC",
                 CA_Mail_Excl, Make_Leaf_SAN (16#81#, "u@bad.example.com."), False);
      Check_IA5 ("X509-H5: empty excluded URI constraint fails closed",
                 CA_URI_Empty, Make_Leaf_SAN (16#86#, "https://good.other.org/a"), False);

      --  Diff-Fuzz Item 1: strict GeneralSubtree validation in NameConstraints
      declare
         BC_Ext : constant X509.Byte_Seq :=
           TLV (16#30#,
                (16#06#, 16#03#, 16#55#, 16#1D#, 16#13#,
                 16#01#, 16#01#, 16#FF#,
                 16#04#, 16#05#, 16#30#, 16#03#, 16#01#, 16#01#, 16#FF#));
         SKID_Ext : constant X509.Byte_Seq :=
           TLV (16#30#,
                (16#06#, 16#03#, 16#55#, 16#1D#, 16#0E#,
                 16#04#, 16#06#, 16#04#, 16#04#, 16#AA#, 16#BB#, 16#CC#, 16#DD#));
         procedure Check_Bad_NC (Label : String; NC_Val : X509.Byte_Seq) is
            NC_Ext : constant X509.Byte_Seq :=
              TLV (16#30#,
                   (16#06#, 16#03#, 16#55#, 16#1D#, 16#1E#,
                    16#01#, 16#01#, 16#FF#) & TLV (16#04#, NC_Val));
            DER : constant X509.Byte_Seq := Make_Cert (BC_Ext & SKID_Ext & NC_Ext);
            C   : X509.Certificate;
            OK  : Boolean;
         begin
            X509.Parse (DER, C, OK);
            Check ((not OK) or else X509.Has_Bad_Ext_Content (C) or else X509.Has_Bad_DER (C),
                   Label);
         end Check_Bad_NC;
      begin
         --  1. Non-SEQUENCE GeneralSubtree (tag 0xA1 instead of 0x30) in excludedSubtrees
         Check_Bad_NC
           ("Item1: non-SEQUENCE GeneralSubtree in excludedSubtrees rejected",
            TLV (16#30#, TLV (16#A1#, TLV (16#A1#, TLV (16#82#, Str_Bytes ("example.com"))))));
         --  2. Unknown GeneralName tag [15] (0x8F) in permittedSubtrees
         Check_Bad_NC
           ("Item1: unknown GeneralName tag 0x8F in NameConstraints rejected",
            TLV (16#30#, TLV (16#A0#, TLV (16#30#, (16#8F#, 16#04#, 16#01#, 16#02#, 16#03#, 16#04#)))));
         --  3. Zero-length iPAddress (87 00) in NameConstraints
         Check_Bad_NC
           ("Item1: zero-length iPAddress in NameConstraints rejected",
            TLV (16#30#, TLV (16#A0#, TLV (16#30#, (16#87#, 16#00#)))));
         --  4. Non-contiguous IPv4 netmask (255.0.255.0) in NameConstraints
         Check_Bad_NC
           ("Item1: non-contiguous IPv4 netmask in NameConstraints rejected",
            TLV (16#30#, TLV (16#A0#, TLV (16#30#,
              (16#87#, 16#08#, 16#0A#, 16#00#, 16#00#, 16#00#, 16#FF#, 16#00#, 16#FF#, 16#00#)))));
         --  5. Non-ASCII byte (0xFF) in dNSName constraint
         Check_Bad_NC
           ("Item1: non-ASCII dNSName in NameConstraints rejected",
            TLV (16#30#, TLV (16#A0#, TLV (16#30#,
              TLV (16#82#, Str_Bytes ("example.com") & (0 => 16#FF#))))));
         --  6. Trailing bytes (e.g. non-omitted minimum/garbage) inside GeneralSubtree
         Check_Bad_NC
           ("Item1: trailing field inside GeneralSubtree rejected",
            TLV (16#30#, TLV (16#A0#, TLV (16#30#,
              TLV (16#82#, Str_Bytes ("example.com")) & (16#80#, 16#01#, 16#01#)))));

         --  Bug B Security Test: Excluded DirName (PrintableString) MUST match BMPString leaf Subject!
         declare
            Ver     : constant X509.Byte_Seq := (16#A0#, 16#03#, 16#02#, 16#01#, 16#02#);
            Ser     : constant X509.Byte_Seq := (16#02#, 16#01#, 16#09#);
            Sig_Alg : constant X509.Byte_Seq :=
              TLV (16#30#, (16#06#, 16#08#, 16#2A#, 16#86#, 16#48#, 16#CE#, 16#3D#, 16#04#, 16#03#, 16#02#));
            Iss_DN  : constant X509.Byte_Seq :=
              TLV (16#30#, TLV (16#31#, TLV (16#30#,
                     (16#06#, 16#03#, 16#55#, 16#04#, 16#03#,
                      16#13#, 16#04#, 16#54#, 16#65#, 16#73#, 16#74#))));
            Excl_DN : constant X509.Byte_Seq :=
              TLV (16#30#, TLV (16#31#, TLV (16#30#,
                     (16#06#, 16#03#, 16#55#, 16#04#, 16#03#,
                      16#13#, 16#04#, 16#65#, 16#76#, 16#69#, 16#6C#))));  --  CN=evil (PrintableString)
            Leaf_BMP_DN : constant X509.Byte_Seq :=
              TLV (16#30#, TLV (16#31#, TLV (16#30#,
                     (16#06#, 16#03#, 16#55#, 16#04#, 16#03#,
                      16#1E#, 16#08#, 16#00#, 16#45#, 16#00#, 16#56#, 16#00#, 16#49#, 16#00#, 16#4C#))));  --  CN=EVIL (BMPString)
            T1      : constant X509.Byte_Seq :=
              (16#17#, 16#0D#,
               16#32#, 16#36#, 16#30#, 16#31#, 16#30#, 16#31#,
               16#30#, 16#30#, 16#30#, 16#30#, 16#30#, 16#30#, 16#5A#);
            T2      : constant X509.Byte_Seq :=
              (16#17#, 16#0D#,
               16#32#, 16#37#, 16#30#, 16#31#, 16#30#, 16#31#,
               16#30#, 16#30#, 16#30#, 16#30#, 16#30#, 16#30#, 16#5A#);
            Val     : constant X509.Byte_Seq := TLV (16#30#, T1 & T2);
            SPKI_Alg : constant X509.Byte_Seq :=
              TLV (16#30#,
                   (16#06#, 16#07#, 16#2A#, 16#86#, 16#48#, 16#CE#, 16#3D#, 16#02#, 16#01#,
                    16#06#, 16#08#, 16#2A#, 16#86#, 16#48#, 16#CE#, 16#3D#, 16#03#, 16#01#, 16#07#));
            EC_Pt   : constant X509.Byte_Seq (0 .. 65) := (0 => 16#00#, 1 => 16#04#, others => 16#11#);
            SPKI    : constant X509.Byte_Seq := TLV (16#30#, SPKI_Alg & TLV (16#03#, EC_Pt));
            Sig_BS  : constant X509.Byte_Seq := (16#03#, 16#05#, 16#00#, 16#01#, 16#02#, 16#03#, 16#04#);
            NC_Excl_Dir : constant X509.Byte_Seq :=
              TLV (16#30#,
                   (16#06#, 16#03#, 16#55#, 16#1D#, 16#1E#,
                    16#01#, 16#01#, 16#FF#)
                   & TLV (16#04#, TLV (16#30#, TLV (16#A1#, TLV (16#30#, TLV (16#A4#, Excl_DN))))));
            CA_DER   : constant X509.Byte_Seq := Make_Cert (BC_Ext & SKID_Ext & NC_Excl_Dir);
            Leaf_TBS : constant X509.Byte_Seq :=
              TLV (16#30#, Ver & Ser & Sig_Alg & Iss_DN & Val & Leaf_BMP_DN & SPKI);
            Leaf_DER : constant X509.Byte_Seq := TLV (16#30#, Leaf_TBS & Sig_Alg & Sig_BS);
         begin
            Check_IA5 ("BugB: excluded DirName PrintableString blocks BMPString leaf Subject",
                       CA_DER, Leaf_DER, False);

            --  Round 6 Red Tests: X509-R6-H2 (IA5String case & tag smuggling),
            --  X509-R6-M2 (URI backslash), X509-R6-M3 (CN trailing dot, Subject emailAddress,
            --  malformed excluded rfc822Name/URI).
            declare
               Empty_Bytes : constant X509.Byte_Seq (1 .. 0) := (others => 0);

               function Make_Leaf (Subj_DN : X509.Byte_Seq; Exts : X509.Byte_Seq) return X509.Byte_Seq is
                  Ext_Block : constant X509.Byte_Seq :=
                    (if Exts'Length = 0 then Empty_Bytes
                     else TLV (16#A3#, TLV (16#30#, Exts)));
                  TBS : constant X509.Byte_Seq :=
                    TLV (16#30#, Ver & Ser & Sig_Alg & Iss_DN & Val & Subj_DN & SPKI & Ext_Block);
               begin
                  return TLV (16#30#, TBS & Sig_Alg & Sig_BS);
               end Make_Leaf;

               function Make_CA_NC (NC_Body : X509.Byte_Seq) return X509.Byte_Seq is
                  NC_Ext : constant X509.Byte_Seq :=
                    TLV (16#30#,
                         (16#06#, 16#03#, 16#55#, 16#1D#, 16#1E#,
                          16#01#, 16#01#, 16#FF#)
                         & TLV (16#04#, TLV (16#30#, NC_Body)));
               begin
                  return Make_Cert (BC_Ext & SKID_Ext & NC_Ext);
               end Make_CA_NC;

               --  OID 0.9.2342.19200300.100.1.25 (domainComponent, DC)
               OID_DC : constant X509.Byte_Seq :=
                 (16#06#, 16#0A#, 16#09#, 16#92#, 16#26#, 16#89#, 16#93#, 16#F2#, 16#2C#, 16#64#, 16#01#, 16#19#);
               --  OID 1.2.840.113549.1.9.1 (emailAddress)
               OID_Email : constant X509.Byte_Seq :=
                 (16#06#, 16#09#, 16#2A#, 16#86#, 16#48#, 16#86#, 16#F7#, 16#0D#, 16#01#, 16#09#, 16#01#);

               DC_Evil_Low : constant X509.Byte_Seq :=
                 TLV (16#30#, TLV (16#31#, TLV (16#30#, OID_DC & TLV (16#16#, Str_Bytes ("evil")))));
               DC_Evil_Up : constant X509.Byte_Seq :=
                 TLV (16#30#, TLV (16#31#, TLV (16#30#, OID_DC & TLV (16#16#, Str_Bytes ("EVIL")))));

               Org_UTF8 : constant X509.Byte_Seq :=
                 TLV (16#30#, TLV (16#31#, TLV (16#30#,
                      (16#06#, 16#03#, 16#55#, 16#04#, 16#0A#) & TLV (16#0C#, Str_Bytes ("evil")))));
               Org_T61 : constant X509.Byte_Seq :=
                 TLV (16#30#, TLV (16#31#, TLV (16#30#,
                      (16#06#, 16#03#, 16#55#, 16#04#, 16#0A#) & TLV (16#14#, Str_Bytes ("EVIL")))));

               CN_Evil_Dot : constant X509.Byte_Seq :=
                 TLV (16#30#, TLV (16#31#, TLV (16#30#,
                      (16#06#, 16#03#, 16#55#, 16#04#, 16#03#) & TLV (16#0C#, Str_Bytes ("evil.com.")))));

               Subj_Bad_Email : constant X509.Byte_Seq :=
                 TLV (16#30#, TLV (16#31#, TLV (16#30#,
                      OID_Email & TLV (16#16#, Str_Bytes ("bad@evil.com")))));

               SAN_Good_Email : constant X509.Byte_Seq :=
                 TLV (16#30#,
                      (16#06#, 16#03#, 16#55#, 16#1D#, 16#11#)
                      & TLV (16#04#, TLV (16#30#, TLV (16#81#, Str_Bytes ("ok@good.com")))));

               SAN_URI_Backslash_Perm : constant X509.Byte_Seq :=
                 TLV (16#30#,
                      (16#06#, 16#03#, 16#55#, 16#1D#, 16#11#)
                      & TLV (16#04#, TLV (16#30#, TLV (16#86#, Str_Bytes ("https://evil.com\@good.com/")))));

               SAN_URI_Backslash_Excl : constant X509.Byte_Seq :=
                 TLV (16#30#,
                      (16#06#, 16#03#, 16#55#, 16#1D#, 16#11#)
                      & TLV (16#04#, TLV (16#30#, TLV (16#86#, Str_Bytes ("https://evil.com\foo/")))));

               SAN_URI_Good : constant X509.Byte_Seq :=
                 TLV (16#30#,
                      (16#06#, 16#03#, 16#55#, 16#1D#, 16#11#)
                      & TLV (16#04#, TLV (16#30#, TLV (16#86#, Str_Bytes ("https://ok.example.com/")))));
            begin
               --  X509-R6-H2a: IA5String DC=evil exclusion blocks DC=EVIL
               Check_IA5 ("X509-R6-H2a: excluded DirName IA5String DC=evil blocks DC=EVIL",
                          Make_CA_NC (TLV (16#A1#, TLV (16#30#, TLV (16#A4#, DC_Evil_Low)))),
                          Make_Leaf (DC_Evil_Up, Empty_Bytes),
                          False);
               --  X509-R6-H2b: excluded DirName UTF8String O=evil blocks T61String O=EVIL
               Check_IA5 ("X509-R6-H2b: excluded DirName UTF8String O=evil blocks T61String O=EVIL",
                          Make_CA_NC (TLV (16#A1#, TLV (16#30#, TLV (16#A4#, Org_UTF8)))),
                          Make_Leaf (Org_T61, Empty_Bytes),
                          False);
               --  X509-R6-M2a: URI backslash userinfo confusion rejected under permitted good.com
               Check_IA5 ("X509-R6-M2a: URI https://evil.com\\@good.com/ rejected under permitted good.com",
                          Make_CA_NC (TLV (16#A0#, TLV (16#30#, TLV (16#86#, Str_Bytes ("good.com"))))),
                          Make_Leaf (Iss_DN, SAN_URI_Backslash_Perm),
                          False);
               --  X509-R6-M2b: URI backslash host confusion rejected under excluded evil.com
               Check_IA5 ("X509-R6-M2b: URI https://evil.com\\foo/ rejected under excluded evil.com",
                          Make_CA_NC (TLV (16#A1#, TLV (16#30#, TLV (16#86#, Str_Bytes ("evil.com"))))),
                          Make_Leaf (Iss_DN, SAN_URI_Backslash_Excl),
                          False);
               --  X509-R6-M3a: CN trailing dot evil.com. blocked by excluded evil.com
               Check_IA5 ("X509-R6-M3a: Subject CN 'evil.com.' blocked by excluded dNSName evil.com",
                          Make_CA_NC (TLV (16#A1#, TLV (16#30#, TLV (16#82#, Str_Bytes ("evil.com"))))),
                          Make_Leaf (CN_Evil_Dot, Empty_Bytes),
                          False);
               --  X509-R6-M3b: Subject emailAddress=bad@evil.com still blocked even when SAN has email
               Check_IA5 ("X509-R6-M3b: Subject emailAddress blocked by excluded evil.com even with SAN email",
                          Make_CA_NC (TLV (16#A1#, TLV (16#30#, TLV (16#81#, Str_Bytes ("evil.com"))))),
                          Make_Leaf (Subj_Bad_Email, SAN_Good_Email),
                          False);
               --  X509-R6-M3c: Malformed excluded rfc822Name ("@evil.com") fails closed
               Check_Bad_NC
                 ("X509-R6-M3c: malformed excluded rfc822Name '@evil.com' rejected at parse",
                  TLV (16#30#, TLV (16#A1#, TLV (16#30#, TLV (16#81#, Str_Bytes ("@evil.com"))))));
               --  X509-R6-M3d: Malformed excluded URI ("https://evil.com") fails closed
               Check_Bad_NC
                 ("X509-R6-M3d: malformed excluded URI 'https://evil.com' rejected at parse",
                  TLV (16#30#, TLV (16#A1#, TLV (16#30#, TLV (16#86#, Str_Bytes ("https://evil.com"))))));
               --  Sanity: well-formed URI under permitted .example.com still passes
               Check_IA5 ("X509-R6 baseline: valid URI https://ok.example.com/ allowed under .example.com",
                          Make_CA_NC (TLV (16#A0#, TLV (16#30#, TLV (16#86#, Str_Bytes (".example.com"))))),
                          Make_Leaf (Iss_DN, SAN_URI_Good),
                          True);

               --  Round 7 cold-audit witness tests (X509-R7-H1, H2, M1, M2):
               declare
                  --  BMPString "admin@evil.com" (UTF-16BE)
                  BMP_Email : constant X509.Byte_Seq :=
                    (0, 16#61#, 0, 16#64#, 0, 16#6D#, 0, 16#69#, 0, 16#6E#,
                     0, 16#40#, 0, 16#65#, 0, 16#76#, 0, 16#69#, 0, 16#6C#,
                     0, 16#2E#, 0, 16#63#, 0, 16#6F#, 0, 16#6D#);
                  Subj_BMP_Email : constant X509.Byte_Seq :=
                    TLV (16#30#, TLV (16#31#, TLV (16#30#, OID_Email & TLV (16#1E#, BMP_Email))));
                  Subj_Space_Email : constant X509.Byte_Seq :=
                    TLV (16#30#, TLV (16#31#, TLV (16#30#, OID_Email & TLV (16#16#, Str_Bytes ("admin@evil.com ")))));
                  Subj_UpLocal_Email : constant X509.Byte_Seq :=
                    TLV (16#30#, TLV (16#31#, TLV (16#30#, OID_Email & TLV (16#16#, Str_Bytes ("ADMIN@evil.com")))));

                  --  OU=Finance encoded as UTF8String vs VisibleString (0x1A) vs invalid UTF-8
                  OID_OU : constant X509.Byte_Seq := (16#06#, 16#03#, 16#55#, 16#04#, 16#0B#);
                  OU_UTF8 : constant X509.Byte_Seq :=
                    TLV (16#30#, TLV (16#31#, TLV (16#30#, OID_OU & TLV (16#0C#, Str_Bytes ("Finance")))));
                  OU_Vis : constant X509.Byte_Seq :=
                    TLV (16#30#, TLV (16#31#, TLV (16#30#, OID_OU & TLV (16#1A#, Str_Bytes ("Finance")))));
                  --  Overlong UTF-8 space (0xC0 0xA0) trailing "Finance"
                  OU_BadUTF8 : constant X509.Byte_Seq :=
                    TLV (16#30#, TLV (16#31#, TLV (16#30#,
                         OID_OU & TLV (16#0C#, Str_Bytes ("Finance") & (16#C0#, 16#A0#)))));

                  --  Multi-CN: CN=evil.com, CN=good.com
                  OID_CN_B : constant X509.Byte_Seq := (16#06#, 16#03#, 16#55#, 16#04#, 16#03#);
                  Dual_CN : constant X509.Byte_Seq :=
                    TLV (16#30#,
                         TLV (16#31#, TLV (16#30#, OID_CN_B & TLV (16#0C#, Str_Bytes ("evil.com"))))
                         & TLV (16#31#, TLV (16#30#, OID_CN_B & TLV (16#0C#, Str_Bytes ("good.com")))));
                  SAN_Good_DNS : constant X509.Byte_Seq :=
                    TLV (16#30#,
                         (16#06#, 16#03#, 16#55#, 16#1D#, 16#11#)
                         & TLV (16#04#, TLV (16#30#, TLV (16#82#, Str_Bytes ("good.com")))));
                  Leaf_Dual_CN_SAN : constant X509.Byte_Seq := Make_Leaf (Dual_CN, SAN_Good_DNS);
                  Leaf_BadUTF8     : constant X509.Byte_Seq := Make_Leaf (OU_BadUTF8, Empty_Bytes);
                  Leaf_BMP_Email   : constant X509.Byte_Seq := Make_Leaf (Subj_BMP_Email, Empty_Bytes);
                  C_Tmp : X509.Certificate;
                  P_OK  : Boolean;
               begin
                  --  X509-R7-H1a: BMPString emailAddress rejected at parse AND fails NC exclusion
                  X509.Parse (Leaf_BMP_Email, C_Tmp, P_OK);
                  Check (not (P_OK and then X509.Is_Structurally_Valid (C_Tmp, (2025, 6, 1, 0, 0, 0))),
                         "X509-R7-H1a: Subject emailAddress as BMPString rejected structurally");
                  Check_IA5 ("X509-R7-H1a: BMPString emailAddress fails closed under excluded evil.com",
                             Make_CA_NC (TLV (16#A1#, TLV (16#30#, TLV (16#81#, Str_Bytes ("evil.com"))))),
                             Leaf_BMP_Email, False);
                  --  X509-R7-H1b: trailing space emailAddress fails closed under excluded evil.com
                  Check_IA5 ("X509-R7-H1b: trailing-space emailAddress fails closed under excluded evil.com",
                             Make_CA_NC (TLV (16#A1#, TLV (16#30#, TLV (16#81#, Str_Bytes ("evil.com"))))),
                             Make_Leaf (Subj_Space_Email, Empty_Bytes), False);
                  --  X509-R7-H1c: uppercase local-part Subject emailAddress blocked by excluded admin@evil.com
                  Check_IA5 ("X509-R7-H1c: ADMIN@evil.com blocked by excluded admin@evil.com",
                             Make_CA_NC (TLV (16#A1#, TLV (16#30#, TLV (16#81#, Str_Bytes ("admin@evil.com"))))),
                             Make_Leaf (Subj_UpLocal_Email, Empty_Bytes), False);
                  --  X509-R7-H2a: VisibleString OU=Finance blocked by excluded UTF8String OU=Finance
                  Check_IA5 ("X509-R7-H2a: excluded DirName UTF8 OU=Finance blocks VisibleString OU=Finance",
                             Make_CA_NC (TLV (16#A1#, TLV (16#30#, TLV (16#A4#, OU_UTF8)))),
                             Make_Leaf (OU_Vis, Empty_Bytes), False);
                  --  X509-R7-H2b: invalid UTF-8 in Subject rejected at parse AND fails closed on excluded DirName
                  X509.Parse (Leaf_BadUTF8, C_Tmp, P_OK);
                  Check (not (P_OK and then X509.Is_Structurally_Valid (C_Tmp, (2025, 6, 1, 0, 0, 0))),
                         "X509-R7-H2b: overlong UTF-8 in Subject DN rejected structurally");
                  Check_IA5 ("X509-R7-H2b: invalid UTF-8 OU fails closed under excluded DirName OU=Finance",
                             Make_CA_NC (TLV (16#A1#, TLV (16#30#, TLV (16#A4#, OU_UTF8)))),
                             Leaf_BadUTF8, False);
                  --  X509-R7-M1: Subject emailAddress bad@evil.com blocked under permitted .good.com even with SAN email
                  Check_IA5 ("X509-R7-M1: Subject emailAddress checked against permitted even when SAN has email",
                             Make_CA_NC (TLV (16#A0#, TLV (16#30#, TLV (16#81#, Str_Bytes ("good.com"))))),
                             Make_Leaf (Subj_Bad_Email, SAN_Good_Email), False);
                  --  X509-R7-M2a: CN_In_SAN rejects CN=evil.com, CN=good.com when SAN only has good.com
                  X509.Parse (Leaf_Dual_CN_SAN, C_Tmp, P_OK);
                  Check (P_OK and then not X509.CN_In_SAN (C_Tmp, Leaf_Dual_CN_SAN),
                         "X509-R7-M2a: CN_In_SAN rejects dual CN (evil.com + good.com) when SAN only has good.com");
                  --  X509-R7-M2b: Dual CN (evil.com + good.com) blocked by excluded dNSName evil.com
                  Check_IA5 ("X509-R7-M2b: Dual CN (evil.com + good.com) blocked by excluded evil.com",
                             Make_CA_NC (TLV (16#A1#, TLV (16#30#, TLV (16#82#, Str_Bytes ("evil.com"))))),
                             Make_Leaf (Dual_CN, Empty_Bytes), False);
               end;
            end;
         end;
      end;
   end Test_IA5_NC_Fail_Closed;
begin
   Ada.Text_IO.Put_Line ("--- X509.Satisfies_Name_Constraints ---");
   --  ca_plain: permitted example.com, excluded bad.example.com
   Case_NC ("san_ok",       "ca_plain", True,  "SAN subdomain of permitted");
   Case_NC ("san_apex",     "ca_plain", True,  "SAN equal to permitted apex");
   Case_NC ("san_bad",      "ca_plain", False, "SAN outside permitted");
   Case_NC ("san_excl",     "ca_plain", False, "SAN equal to excluded");
   Case_NC ("san_excl_sub", "ca_plain", False, "SAN below excluded");
   Case_NC ("cn_ok",        "ca_plain", True,  "CN-only inside permitted");
   Case_NC ("cn_bad",       "ca_plain", False, "CN-only outside permitted (SR-09)");
   Case_NC ("cn_excl",      "ca_plain", False, "CN-only equal to excluded");
   --  ca_dot: permitted .example.com -- a malformed dNSName constraint
   --  (RFC 5280 4.2.1.10); nothing validates under it, whatever the name.
   Case_NC ("dot_sub",      "ca_dot",   False, "leading-dot constraint is malformed: subdomain rejected");
   Case_NC ("dot_apex",     "ca_dot",   False, "leading-dot constraint is malformed: apex rejected");
   Case_NC ("dot_wild",     "ca_dot",   False, "leading-dot constraint is malformed: wildcard rejected");
   Case_NC ("dot_other",    "ca_dot",   False, "leading-dot constraint is malformed: other domain rejected");
   Case_NC ("dot_cn_sub",   "ca_dot",   False, "leading-dot constraint is malformed: CN-only rejected");
   Case_NC ("dot_cn_apex",  "ca_dot",   False, "leading-dot constraint is malformed: CN-only apex rejected");
   --  Round 3: >16 SANs (overflow beyond Max_SANs) still enforce permitted & excluded NC
   Case_NC ("san_17_ok",    "ca_plain", True,  "17th SAN inside permitted");
   Case_NC ("san_17_bad",   "ca_plain", False, "17th SAN outside permitted rejected");
   Case_NC ("san_17_excl",  "ca_plain", False, "17th SAN in excluded subtree rejected");
   --  fail-closed on undecodable subtrees
   Case_Malformed ("san_excl", "ca_plain");
   Case_Malformed ("san_bad",  "ca_plain");
   --  X509-H1: malformed outer tag, reordered [1]/[0], and trailing unknown tag in NameConstraints
   Case_NC_Non_Sequence ("san_bad", "ca_plain");
   Case_NC_Reordered    ("san_bad", "ca_plain");
   Case_NC_Trailing_Tag ("ca_plain");
   --  X509-H5: URI & rfc822Name excluded NameConstraints fail closed
   Test_IA5_NC_Fail_Closed;
   Ada.Text_IO.New_Line;
   Ada.Text_IO.Put_Line ("=== Results:" & Natural'Image (Total - Failures) & " /" & Total'Image
                         & " passed," & Failures'Image & " failed ===");
   if Failures > 0 then
      CLI.Set_Exit_Status (1);
   end if;
end NC_Test;

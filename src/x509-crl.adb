with X509.DER;     use X509.DER;
with X509.DER_Ext; use X509.DER_Ext;

package body X509.CRL with
   SPARK_Mode => On
is
   ----------------------------------------------------------------------------
   --  OIDs local to CRLs (RFC 5280 5.2 / 5.3)
   ----------------------------------------------------------------------------

   OID_CRL_NUMBER      : constant Byte_Seq (0 .. 2) := (16#55#, 16#1D#, 16#14#);  --  2.5.29.20
   OID_REASON_CODE     : constant Byte_Seq (0 .. 2) := (16#55#, 16#1D#, 16#15#);  --  2.5.29.21
   OID_INVALIDITY_DATE : constant Byte_Seq (0 .. 2) := (16#55#, 16#1D#, 16#18#);  --  2.5.29.24
   OID_DELTA_CRL       : constant Byte_Seq (0 .. 2) := (16#55#, 16#1D#, 16#1B#);  --  2.5.29.27
   OID_IDP             : constant Byte_Seq (0 .. 2) := (16#55#, 16#1D#, 16#1C#);  --  2.5.29.28
   OID_FRESHEST_CRL    : constant Byte_Seq (0 .. 2) := (16#55#, 16#1D#, 16#2E#);  --  2.5.29.46
   OID_ISSUER_ALT_NAME : constant Byte_Seq (0 .. 2) := (16#55#, 16#1D#, 16#12#);  --  2.5.29.18
   OID_EXPIRED_ON_CRL  : constant Byte_Seq (0 .. 2) := (16#55#, 16#1D#, 16#3C#);  --  2.5.29.60

   TAG_CRL_EXTENSIONS  : constant Byte := 16#A0#;  --  [0] EXPLICIT
   TAG_ENUMERATED      : constant Byte := 16#0A#;

   ----------------------------------------------------------------------------
   --  Getters
   ----------------------------------------------------------------------------

   function Version         (V : CRL_View) return Natural      is (V.CRL_Version);
   function TBS             (V : CRL_View) return Span         is (V.S_TBS);
   function Issuer_Raw      (V : CRL_View) return Span         is (V.S_Issuer_Raw);
   function This_Update     (V : CRL_View) return Date_Time    is (V.This_Upd);
   function Has_Next_Update (V : CRL_View) return Boolean      is (V.Has_Next);
   function Next_Update     (V : CRL_View) return Date_Time    is (V.Next_Upd);
   function Sig_Algorithm   (V : CRL_View) return Algorithm_ID is (V.Sig_Algo);
   function Sig_Algorithm_2 (V : CRL_View) return Algorithm_ID is (V.Sig_Algo_2);

   function Sig_Algs_Raw_Match (DER : Byte_Seq; V : CRL_View) return Boolean is
     (V.S_Sig_Alg_1.Present
      and then V.S_Sig_Alg_2.Present
      and then Spans_Equal (DER, V.S_Sig_Alg_1, V.S_Sig_Alg_2));

   function Has_Entry_Extensions (V : CRL_View) return Boolean is (V.Has_Entry_Ext);
   function Sig_Length      (V : CRL_View) return N32          is (V.Sig_Buf_Len);
   function Revoked_Count   (V : CRL_View) return N32          is (V.Revoked_Num);

   function Sig_Data (V : CRL_View) return Byte_Seq is
     (V.Sig_Buf (0 .. V.Sig_Buf_Len - 1));

   function Authority_Key_ID (V : CRL_View) return Span    is (V.S_AKID);
   function Has_CRL_Number   (V : CRL_View) return Boolean is (V.Has_Number);
   function CRL_Number       (V : CRL_View) return Span    is (V.S_CRL_Number);
   function Is_Delta_CRL     (V : CRL_View) return Boolean is (V.Is_Delta);

   function Has_IDP                    (V : CRL_View) return Boolean is (V.IDP_Present);
   function IDP_Has_Distribution_Point (V : CRL_View) return Boolean is (V.IDP_DP);
   function IDP_Distribution_Point     (V : CRL_View) return Span    is (V.S_IDP_DP);
   function IDP_Only_User_Certs        (V : CRL_View) return Boolean is (V.IDP_User);
   function IDP_Only_CA_Certs          (V : CRL_View) return Boolean is (V.IDP_CA);
   function IDP_Only_Some_Reasons      (V : CRL_View) return Boolean is (V.IDP_Reasons);
   function IDP_Indirect_CRL           (V : CRL_View) return Boolean is (V.IDP_Indirect);
   function IDP_Only_Attribute_Certs   (V : CRL_View) return Boolean is (V.IDP_Attr);

   function Has_Unknown_Critical_Extension (V : CRL_View) return Boolean is
     (V.Unknown_Crit);
   function Has_Bad_Extension (V : CRL_View) return Boolean is (V.Bad_Ext);
   function Has_Critical_Entry_Extension (V : CRL_View) return Boolean is
     (V.Crit_Entry_Ext);

   ----------------------------------------------------------------------------
   --  One revokedCertificates entry
   --
   --  RevokedCertificate ::= SEQUENCE {
   --     userCertificate    CertificateSerialNumber,
   --     revocationDate     Time,
   --     crlEntryExtensions Extensions OPTIONAL }
   --
   --  Parses the entry at Pos and advances Pos past it. Serial is the
   --  INTEGER content span (never empty on success).
   ----------------------------------------------------------------------------

   procedure Parse_Entry
     (DER           : in     Byte_Seq;
      Pos           : in out N32;
      Serial        :    out Span;
      Rev_Date      :    out Date_Time;
      Has_Reason    :    out Boolean;
      Reason        :    out Natural;
      Crit_Ext      :    out Boolean;
      Has_Entry_Ext :    out Boolean;
      OK            : in out Boolean)
   with Pre  => OK and DER'First = 0 and Pos <= DER'Last
                and DER'Last < N32'Last,
        Post => (if OK then
                   Pos > Pos'Old and Pos <= DER'Last + 1
                   and Serial.Present
                   and Span_In_Range (Serial, DER'Last)
                   and Is_Valid_Date_Time (Rev_Date)
                   and (if Has_Reason then Reason <= 10 and Reason /= 7))
   is
      Entry_Len : N32;
      Entry_End : N32;
      Ser_Len   : N32;
   begin
      Serial        := (0, 0, False);
      Rev_Date      := (others => 0);
      Has_Reason    := False;
      Reason        := 0;
      Crit_Ext      := False;
      Has_Entry_Ext := False;

      Parse_Sequence_Hdr (DER, Pos, Entry_Len, OK);
      if not OK then return; end if;
      Entry_End := Pos + Entry_Len;

      --  userCertificate INTEGER
      if Pos >= Entry_End or else DER (Pos) /= TAG_INTEGER then
         OK := False; return;
      end if;
      Pos := Pos + 1;
      if Pos > DER'Last then OK := False; return; end if;
      Parse_Length (DER, Pos, Ser_Len, OK);
      if not OK then return; end if;
      if Ser_Len = 0 or else not Can_Read (DER, Pos, Ser_Len)
        or else not Is_Minimal_DER_Integer (DER, Pos, Ser_Len)
      then
         OK := False; return;
      end if;
      Serial := Make_Span (DER, Pos, Ser_Len);
      Pos := Pos + Ser_Len;
      if Pos > Entry_End then OK := False; return; end if;

      --  revocationDate Time
      if Pos >= Entry_End then OK := False; return; end if;
      Parse_Time_TLV (DER, Pos, Rev_Date, OK);
      if not OK then return; end if;
      if Pos > Entry_End then OK := False; return; end if;

      --  crlEntryExtensions Extensions OPTIONAL
      if Pos < Entry_End then
         Has_Entry_Ext := True;
         declare
            Max_Entry_Exts : constant := 16;
            type Entry_OID_Array is array (1 .. Max_Entry_Exts) of Span;
            Seen_OIDs  : Entry_OID_Array := (others => (0, 0, False));
            Seen_Count : Natural range 0 .. Max_Entry_Exts := 0;
            Exts_Len   : N32;
            Exts_End   : N32;
         begin
            Parse_Sequence_Hdr (DER, Pos, Exts_Len, OK);
            if not OK then return; end if;
            Exts_End := Pos + Exts_Len;
            if Exts_End /= Entry_End or else Exts_Len = 0 then
               OK := False; return;
            end if;

            while OK and then Pos < Exts_End loop
               pragma Loop_Invariant (Pos <= DER'Last);
               pragma Loop_Invariant (Pos > Pos'Loop_Entry - 1);
               pragma Loop_Invariant (Exts_End = Entry_End);
               pragma Loop_Invariant
                 (if Has_Reason then Reason <= 10 and Reason /= 7);
               pragma Loop_Invariant
                 (for all K in 1 .. Seen_Count =>
                    Span_In_Range (Seen_OIDs (K), DER'Last));
               pragma Loop_Variant (Increases => Pos);
               declare
                  OID_Start, OID_Len : N32;
                  Val_Start, Val_Len : N32;
                  Critical           : Boolean;
                  Cur_OID            : Span;
               begin
                  Next_Extension (DER, Pos, OID_Start, OID_Len, Critical,
                                  Val_Start, Val_Len, OK);
                  if not OK then return; end if;
                  if Pos > Exts_End then OK := False; return; end if;

                  Cur_OID := Make_Span (DER, OID_Start, OID_Len);
                  for J in 1 .. Seen_Count loop
                     pragma Loop_Invariant
                       (for all K in 1 .. Seen_Count =>
                          Span_In_Range (Seen_OIDs (K), DER'Last));
                     if Spans_Equal (DER, Seen_OIDs (J), Cur_OID) then
                        OK := False;
                        return;
                     end if;
                  end loop;
                  if Seen_Count = Max_Entry_Exts then
                     OK := False;
                     return;
                  end if;
                  Seen_Count := Seen_Count + 1;
                  Seen_OIDs (Seen_Count) := Cur_OID;

                  if OID_Match (DER, OID_Start, OID_Len, OID_REASON_CODE) then
                     --  RFC 5280 §5.3.1: reasonCode MUST be non-critical and a valid
                     --  CRLReason ENUMERATED (0..6, 8..10). Fail closed if malformed.
                     if Critical
                       or else Val_Len /= 3
                       or else DER (Val_Start) /= TAG_ENUMERATED
                       or else DER (Val_Start + 1) /= 1
                       or else DER (Val_Start + 2) > 10
                       or else DER (Val_Start + 2) = 7
                     then
                        OK := False;
                        return;
                     end if;
                     Has_Reason := True;
                     Reason := Natural (DER (Val_Start + 2));
                  elsif OID_Match (DER, OID_Start, OID_Len, OID_INVALIDITY_DATE) then
                     --  RFC 5280 §5.3.2: invalidityDate MUST be non-critical and a
                     --  valid GeneralizedTime consuming extnValue exactly.
                     if Critical then
                        OK := False;
                        return;
                     end if;
                     declare
                        Inv_P : N32 := Val_Start;
                        Inv_T : Date_Time;
                     begin
                        Parse_Generalized_Time_TLV (DER, Inv_P, Inv_T, OK);
                        if not OK or else Inv_P /= Val_Start + Val_Len then
                           OK := False;
                           return;
                        end if;
                     end;
                  elsif Critical then
                     --  certificateIssuer (5.3.3) or anything else critical
                     Crit_Ext := True;
                  end if;
               end;
            end loop;
         end;
      end if;

      if Pos /= Entry_End then OK := False; return; end if;
   end Parse_Entry;

   ----------------------------------------------------------------------------
   --  issuingDistributionPoint (5.2.5)
   --
   --  IssuingDistributionPoint ::= SEQUENCE {
   --     distributionPoint          [0] DistributionPointName OPTIONAL,
   --     onlyContainsUserCerts      [1] BOOLEAN DEFAULT FALSE,
   --     onlyContainsCACerts        [2] BOOLEAN DEFAULT FALSE,
   --     onlySomeReasons            [3] ReasonFlags OPTIONAL,
   --     indirectCRL                [4] BOOLEAN DEFAULT FALSE,
   --     onlyContainsAttributeCerts [5] BOOLEAN DEFAULT FALSE }
   ----------------------------------------------------------------------------

   procedure Parse_IDP
     (Ext       : in     Byte_Seq;
      Has_DP    :    out Boolean;
      DP_Name   :    out Span;
      Only_User :    out Boolean;
      Only_CA   :    out Boolean;
      Reasons   :    out Boolean;
      Indirect  :    out Boolean;
      Only_Attr :    out Boolean;
      OK        : in out Boolean)
   with Pre  => OK and Ext'Length > 0 and Ext'Last < N32'Last,
        Post => Span_In_Range (DP_Name, Ext'Last)
   is
      P              : N32 := Ext'First;
      Seq_Len        : N32;
      Seq_End        : N32;
      Last_Tag_Order : Natural := 0;
   begin
      Has_DP := False; Only_User := False; Only_CA := False;
      Reasons := False; Indirect := False; Only_Attr := False;
      DP_Name := (0, 0, False);

      Parse_Sequence_Hdr (Ext, P, Seq_Len, OK);
      if not OK then return; end if;
      Seq_End := P + Seq_Len;
      if Seq_End /= Ext'Last + 1 then OK := False; return; end if;

      while OK and then P < Seq_End loop
         pragma Loop_Invariant (P in Ext'Range);
         pragma Loop_Invariant (Seq_End = Ext'Last + 1);
         pragma Loop_Invariant (Span_In_Range (DP_Name, Ext'Last));
         pragma Loop_Variant (Increases => P);
         declare
            Tag       : constant Byte := Ext (P);
            Tag_Order : Natural;
            Len       : N32;
            Flag      : Boolean;
         begin
            case Tag is
               when 16#A0# => Tag_Order := 1;
               when 16#81# => Tag_Order := 2;
               when 16#82# => Tag_Order := 3;
               when 16#83# => Tag_Order := 4;
               when 16#84# => Tag_Order := 5;
               when 16#85# => Tag_Order := 6;
               when others => OK := False; return;
            end case;
            --  RFC 5280 §5.2.5: SEQUENCE fields MUST appear in order and at most once.
            if Tag_Order <= Last_Tag_Order then
               OK := False;
               return;
            end if;
            Last_Tag_Order := Tag_Order;

            P := P + 1;
            if P > Ext'Last then OK := False; return; end if;
            Parse_Length (Ext, P, Len, OK);
            if not OK then return; end if;
            if not Can_Read (Ext, P, Len) then OK := False; return; end if;
            case Tag is
               when 16#A0# =>
                  --  [0] EXPLICIT DistributionPointName: must be non-empty TLV
                  if Len = 0 then
                     OK := False; return;
                  end if;
                  Has_DP := True;
                  DP_Name := Make_Span (Ext, P, Len);
               when 16#81# | 16#82# | 16#84# | 16#85# =>
                  --  IMPLICIT BOOLEAN DEFAULT FALSE (X.690 §11.5: explicit FALSE is non-DER)
                  if Len /= 1 or else Ext (P) /= 16#FF# then
                     OK := False; return;
                  end if;
                  Flag := True;
                  case Tag is
                     when 16#81# => Only_User := Flag;
                     when 16#82# => Only_CA   := Flag;
                     when 16#84# => Indirect  := Flag;
                     when others => Only_Attr := Flag;
                  end case;
               when 16#83# => Reasons := True;
               when others => OK := False; return;
            end case;
            P := P + Len;
            if P > Seq_End then OK := False; return; end if;
         end;
      end loop;
   end Parse_IDP;

   ----------------------------------------------------------------------------
   --  crlExtensions [0] EXPLICIT Extensions (5.2)
   ----------------------------------------------------------------------------

   procedure Parse_CRL_Extensions
     (DER : in     Byte_Seq;
      Pos : in out N32;
      V   : in out CRL_View;
      OK  : in out Boolean)
   with Pre  => OK and DER'First = 0 and Pos <= DER'Last
                and DER'Last < N32'Last
                and Span_In_Range (V.S_AKID, DER'Last)
                and Span_In_Range (V.S_CRL_Number, DER'Last)
                and Span_In_Range (V.S_IDP_DP, DER'Last),
        Post => (if OK then Pos <= DER'Last + 1)
                and V.CRL_Version = V'Old.CRL_Version
                and V.Has_Entry_Ext = V'Old.Has_Entry_Ext
                and V.Sig_Algo = V'Old.Sig_Algo
                and V.Sig_Algo_2 = V'Old.Sig_Algo_2
                and V.S_Sig_Alg_1 = V'Old.S_Sig_Alg_1
                and V.S_Sig_Alg_2 = V'Old.S_Sig_Alg_2
                and V.S_TBS = V'Old.S_TBS
                and V.S_Issuer_Raw = V'Old.S_Issuer_Raw
                and V.S_Revoked = V'Old.S_Revoked
                and V.This_Upd = V'Old.This_Upd
                and V.Has_Next = V'Old.Has_Next
                and V.Next_Upd = V'Old.Next_Upd
                and Span_In_Range (V.S_AKID, DER'Last)
                and Span_In_Range (V.S_CRL_Number, DER'Last)
                and Span_In_Range (V.S_IDP_DP, DER'Last)
   is
      Wrap_End : N32;
      Exts_Len : N32;
      Exts_End : N32;
      --  RFC 5280 5.2: a CRL MUST NOT include more than one instance of a
      --  particular extension. Track seen OID spans (and cap cleanly) so a
      --  duplicate extension can never silently overwrite an earlier one
      --  (e.g. a second issuingDistributionPoint clearing scope flags).
      Max_CRL_Exts : constant := 32;
      Seen_OIDs    : array (1 .. Max_CRL_Exts) of Span := (others => (0, 0, False));
      Seen_Count   : Natural := 0;
   begin
      Enter_Explicit (DER, Pos, TAG_CRL_EXTENSIONS, Wrap_End, OK);
      if not OK then return; end if;

      if Pos >= Wrap_End then OK := False; return; end if;
      Parse_Sequence_Hdr (DER, Pos, Exts_Len, OK);
      if not OK then return; end if;
      Exts_End := Pos + Exts_Len;
      if Exts_End /= Wrap_End then OK := False; return; end if;

      while OK and then Pos < Exts_End loop
         pragma Loop_Invariant (Pos <= DER'Last);
         pragma Loop_Invariant (Span_In_Range (V.S_AKID, DER'Last));
         pragma Loop_Invariant (Span_In_Range (V.S_CRL_Number, DER'Last));
         pragma Loop_Invariant (Span_In_Range (V.S_IDP_DP, DER'Last));
         pragma Loop_Invariant (V.CRL_Version = V'Loop_Entry.CRL_Version);
         pragma Loop_Invariant (V.Has_Entry_Ext = V'Loop_Entry.Has_Entry_Ext);
         pragma Loop_Invariant (V.Sig_Algo = V'Loop_Entry.Sig_Algo);
         pragma Loop_Invariant (V.Sig_Algo_2 = V'Loop_Entry.Sig_Algo_2);
         pragma Loop_Invariant (V.S_Sig_Alg_1 = V'Loop_Entry.S_Sig_Alg_1);
         pragma Loop_Invariant (V.S_Sig_Alg_2 = V'Loop_Entry.S_Sig_Alg_2);
         pragma Loop_Invariant (V.S_TBS = V'Loop_Entry.S_TBS);
         pragma Loop_Invariant (V.S_Issuer_Raw = V'Loop_Entry.S_Issuer_Raw);
         pragma Loop_Invariant (V.S_Revoked = V'Loop_Entry.S_Revoked);
         pragma Loop_Invariant (V.This_Upd = V'Loop_Entry.This_Upd);
         pragma Loop_Invariant (V.Has_Next = V'Loop_Entry.Has_Next);
         pragma Loop_Invariant (V.Next_Upd = V'Loop_Entry.Next_Upd);
         pragma Loop_Invariant (Seen_Count <= Max_CRL_Exts);
         pragma Loop_Invariant
           (for all K in 1 .. Seen_Count =>
              Seen_OIDs (K).Present
              and then Seen_OIDs (K).First <= Seen_OIDs (K).Last
              and then Seen_OIDs (K).Last <= DER'Last);
         pragma Loop_Variant (Increases => Pos);
         declare
            OID_Start, OID_Len : N32;
            Val_Start, Val_Len : N32;
            Critical           : Boolean;
         begin
            Next_Extension (DER, Pos, OID_Start, OID_Len, Critical,
                            Val_Start, Val_Len, OK);
            if not OK then return; end if;
            if Pos > Exts_End then OK := False; return; end if;

            --  Reject duplicate extension OIDs (RFC 5280 5.2).
            if OID_Len > 0 and then Can_Read (DER, OID_Start, OID_Len) then
               for K in 1 .. Seen_Count loop
                  declare
                     S_K   : constant Span := Seen_OIDs (K);
                     K_Len : constant N32 := S_K.Last - S_K.First + 1;
                     Same  : Boolean := (K_Len = OID_Len);
                  begin
                     if Same then
                        for J in N32 range 0 .. OID_Len - 1 loop
                           pragma Loop_Invariant (J < OID_Len);
                           if DER (S_K.First + J) /= DER (OID_Start + J) then
                              Same := False;
                              exit;
                           end if;
                        end loop;
                     end if;
                     if Same then
                        OK := False;
                        return;
                     end if;
                  end;
               end loop;
               if Seen_Count < Max_CRL_Exts then
                  Seen_Count := Seen_Count + 1;
                  Seen_OIDs (Seen_Count) := Make_Span (DER, OID_Start, OID_Len);
               else
                  OK := False;
                  return;
               end if;
            end if;

            if OID_Match (DER, OID_Start, OID_Len, OID_AKID) then
               --  AuthorityKeyIdentifier ::= SEQUENCE { [0] keyIdentifier ... }
               --  RFC 5280 §5.2.1: MUST be non-critical and exact SEQUENCE fit.
               if Critical then
                  V.Bad_Ext := True;
               end if;
               declare
                  P       : N32 := Val_Start;
                  A_Len   : N32;
                  A_End   : N32;
               begin
                  Parse_Sequence_Hdr (DER, P, A_Len, OK);
                  if not OK then return; end if;
                  A_End := P + A_Len;
                  if A_End /= Val_Start + Val_Len then
                     OK := False; return;
                  end if;
                  if P < A_End and then DER (P) = AKID_TAG_KEY_ID then
                     declare
                        K_Len : N32;
                     begin
                        P := P + 1;
                        if P > DER'Last then OK := False; return; end if;
                        Parse_Length (DER, P, K_Len, OK);
                        if not OK then return; end if;
                        if K_Len = 0 or else not Can_Read (DER, P, K_Len)
                          or else P + K_Len > A_End
                        then
                           OK := False; return;
                        end if;
                        V.S_AKID := Make_Span (DER, P, K_Len);
                     end;
                  end if;
               end;

            elsif OID_Match (DER, OID_Start, OID_Len, OID_CRL_NUMBER) then
               declare
                  P     : N32 := Val_Start;
                  N_Len : N32;
               begin
                  if DER (P) /= TAG_INTEGER then OK := False; return; end if;
                  P := P + 1;
                  if P > DER'Last then OK := False; return; end if;
                  Parse_Length (DER, P, N_Len, OK);
                  if not OK then return; end if;
                  if N_Len = 0 or else not Can_Read (DER, P, N_Len)
                    or else not Is_Minimal_DER_Integer (DER, P, N_Len)
                    or else DER (P) >= 16#80#
                    or else P + N_Len /= Val_Start + Val_Len
                  then
                     OK := False; return;
                  end if;
                  V.Has_Number := True;
                  V.S_CRL_Number := Make_Span (DER, P, N_Len);
                  --  RFC 5280 5.2.3: cRLNumber MUST be non-critical
                  if Critical then
                     V.Bad_Ext := True;
                  end if;
               end;

            elsif OID_Match (DER, OID_Start, OID_Len, OID_IDP) then
               V.IDP_Present := True;
               Parse_IDP (DER (Val_Start .. Val_Start + Val_Len - 1),
                          V.IDP_DP, V.S_IDP_DP, V.IDP_User, V.IDP_CA, V.IDP_Reasons,
                          V.IDP_Indirect, V.IDP_Attr, OK);
               if not OK then return; end if;

            elsif OID_Match (DER, OID_Start, OID_Len, OID_DELTA_CRL) then
               V.Is_Delta := True;

            elsif OID_Match (DER, OID_Start, OID_Len, OID_FRESHEST_CRL)
              or else OID_Match (DER, OID_Start, OID_Len, OID_ISSUER_ALT_NAME)
              or else OID_Match (DER, OID_Start, OID_Len, OID_AIA)
              or else OID_Match (DER, OID_Start, OID_Len, OID_EXPIRED_ON_CRL)
            then
               --  Recognized, informational, MUST be non-critical
               if Critical then
                  V.Unknown_Crit := True;
               end if;

            elsif Critical then
               V.Unknown_Crit := True;
            end if;
         end;
      end loop;
   end Parse_CRL_Extensions;

   ----------------------------------------------------------------------------
   --  Parse
   ----------------------------------------------------------------------------

   procedure Parse
     (DER : in     Byte_Seq;
      V   :    out CRL_View;
      OK  :    out Boolean)
   is
      Pos       : N32 := 0;
      Valid     : Boolean := True;
      TBS_Start : N32;
      TBS_Len   : N32;
      TBS_End   : N32;
      C         : CRL_View;
   begin
      C := (Valid_Flag => False, CRL_Version => 1,
            S_TBS => (0, 0, False), S_Issuer_Raw => (0, 0, False),
            S_Revoked => (0, 0, False), S_AKID => (0, 0, False),
            S_CRL_Number => (0, 0, False), S_IDP_DP => (0, 0, False),
            S_Sig_Alg_1 => (0, 0, False), S_Sig_Alg_2 => (0, 0, False),
            This_Upd => (others => 0), Next_Upd => (others => 0),
            Has_Next => False,
            Sig_Algo => Algo_Unknown, Sig_Algo_2 => Algo_Unknown,
            Sig_Buf => (others => 0), Sig_Buf_Len => 0,
            Revoked_Num => 0, Has_Number => False, Is_Delta => False,
            IDP_Present => False, IDP_DP => False, IDP_User => False,
            IDP_CA => False, IDP_Reasons => False, IDP_Indirect => False,
            IDP_Attr => False, Unknown_Crit => False, Bad_Ext => False,
            Crit_Entry_Ext => False, Has_Entry_Ext => False);
      V  := C;
      OK := False;

      --  CertificateList ::= SEQUENCE, must consume the whole buffer
      if Pos > DER'Last then return; end if;
      declare
         Outer_Len : N32;
      begin
         Parse_Sequence_Hdr (DER, Pos, Outer_Len, Valid);
         if not Valid then return; end if;
         if Pos + Outer_Len /= DER'Last + 1 then return; end if;
      end;

      --  TBSCertList ::= SEQUENCE
      TBS_Start := Pos;
      if Pos > DER'Last then return; end if;
      Parse_Sequence_Hdr (DER, Pos, TBS_Len, Valid);
      if not Valid then return; end if;
      TBS_End := Pos + TBS_Len;
      C.S_TBS := (First => TBS_Start, Last => TBS_End - 1, Present => True);

      --  version INTEGER OPTIONAL (must be v2 = 1 when present)
      if Pos < TBS_End and then DER (Pos) = TAG_INTEGER then
         declare
            V_Len : N32;
         begin
            Pos := Pos + 1;
            if Pos > DER'Last then return; end if;
            Parse_Length (DER, Pos, V_Len, Valid);
            if not Valid then return; end if;
            if V_Len /= 1 or else Pos > DER'Last or else DER (Pos) /= 1 then
               return;
            end if;
            C.CRL_Version := 2;
            Pos := Pos + 1;
         end;
      end if;

      --  signature AlgorithmIdentifier (strict parameter & trailing-byte validation)
      if Pos >= TBS_End then return; end if;
      Parse_Sig_Algorithm_ID (DER, Pos, C.Sig_Algo, C.S_Sig_Alg_1, Valid);
      if not Valid or else Pos > TBS_End then return; end if;

      --  issuer Name
      if Pos >= TBS_End then return; end if;
      declare
         Iss_Len : N32;
      begin
         Parse_Sequence_Hdr (DER, Pos, Iss_Len, Valid);
         if not Valid then return; end if;
         if Iss_Len = 0 or else not Can_Read (DER, Pos, Iss_Len) then return; end if;
         C.S_Issuer_Raw := (First => Pos, Last => Pos + Iss_Len - 1, Present => True);
         Pos := Pos + Iss_Len;
         if Pos > TBS_End then return; end if;
      end;

      --  thisUpdate Time
      if Pos >= TBS_End then return; end if;
      Parse_Time_TLV (DER, Pos, C.This_Upd, Valid);
      if not Valid then return; end if;
      if Pos > TBS_End then return; end if;

      --  nextUpdate Time OPTIONAL
      if Pos < TBS_End
        and then (DER (Pos) = TAG_UTCTIME or else DER (Pos) = TAG_GENTIME)
      then
         Parse_Time_TLV (DER, Pos, C.Next_Upd, Valid);
         if not Valid then return; end if;
         if Pos > TBS_End then return; end if;
         C.Has_Next := True;
      end if;

      --  revokedCertificates SEQUENCE OF RevokedCertificate OPTIONAL
      if Pos < TBS_End and then DER (Pos) = TAG_SEQUENCE then
         declare
            R_Len : N32;
            R_End : N32;
            Count : N32 := 0;
         begin
            Parse_Sequence_Hdr (DER, Pos, R_Len, Valid);
            if not Valid then return; end if;
            R_End := Pos + R_Len;
            if R_End > TBS_End then return; end if;
            --  RFC 5280 5.1.2.6: when present the list MUST be non-empty
            if R_Len = 0 then return; end if;
            C.S_Revoked := (First => Pos, Last => R_End - 1, Present => True);

            --  Validate every entry now so Lookup can trust the shape
            while Valid and then Pos < R_End loop
               pragma Loop_Invariant (Pos <= DER'Last);
               pragma Loop_Invariant (R_End <= DER'Last + 1);
               pragma Loop_Invariant (if C.CRL_Version = 1 then not C.Has_Entry_Ext);
               pragma Loop_Variant (Increases => Pos);
               declare
                  Serial        : Span;
                  Rev_Date      : Date_Time;
                  Has_Reason    : Boolean;
                  Reason        : Natural;
                  Crit_Ext      : Boolean;
                  Entry_Has_Ext : Boolean;
               begin
                  Parse_Entry (DER, Pos, Serial, Rev_Date, Has_Reason,
                               Reason, Crit_Ext, Entry_Has_Ext, Valid);
                  if not Valid then return; end if;
                  if Pos > R_End then return; end if;
                  --  RFC 5280 §5.1.2.1 / §5.1.2.6: crlEntryExtensions require v2 CRL
                  if Entry_Has_Ext then
                     if C.CRL_Version = 1 then
                        return;
                     end if;
                     C.Has_Entry_Ext := True;
                  end if;
                  if Crit_Ext then C.Crit_Entry_Ext := True; end if;
                  if Count < N32'Last then Count := Count + 1; end if;
               end;
            end loop;
            C.Revoked_Num := Count;
         end;
      end if;

      --  crlExtensions [0] EXPLICIT Extensions OPTIONAL (RFC 5280 5.1.2.1: v2 only)
      if Pos < TBS_End then
         if C.CRL_Version < 2 then return; end if;
         if DER (Pos) /= TAG_CRL_EXTENSIONS then return; end if;
         Parse_CRL_Extensions (DER, Pos, C, Valid);
         if not Valid then return; end if;
         if Pos /= TBS_End then return; end if;
      end if;

      --  RFC 5280 5.1.2.1: extensions require v2
      if Pos /= TBS_End then return; end if;
      Pos := TBS_End;
      --  RFC 5280 5.2.3: a conforming (v2) CRL MUST carry cRLNumber
      if C.CRL_Version = 2 and then not C.Has_Number then
         C.Bad_Ext := True;
      end if;

      --  signatureAlgorithm AlgorithmIdentifier (outer)
      if Pos > DER'Last then return; end if;
      Parse_Sig_Algorithm_ID (DER, Pos, C.Sig_Algo_2, C.S_Sig_Alg_2, Valid);
      if not Valid then return; end if;
      --  RFC 5280 §5.1.1.2: TBSCertList.signature and outer signatureAlgorithm
      --  MUST be identical byte-for-byte.
      if C.Sig_Algo_2 /= C.Sig_Algo
        or else not Spans_Equal (DER, C.S_Sig_Alg_1, C.S_Sig_Alg_2)
      then
         return;
      end if;

      --  signatureValue BIT STRING
      if Pos > DER'Last or else DER (Pos) /= TAG_BITSTRING then return; end if;
      declare
         Sig_Len : N32;
      begin
         Pos := Pos + 1;
         if Pos > DER'Last then return; end if;
         Parse_Length (DER, Pos, Sig_Len, Valid);
         if not Valid then return; end if;
         if Sig_Len < 2 or else not Can_Read (DER, Pos, Sig_Len) then return; end if;
         --  unused-bits octet must be zero for a signature
         if DER (Pos) /= 0 then return; end if;
         Pos := Pos + 1;
         Sig_Len := Sig_Len - 1;
         if Sig_Len > Max_Sig_Bytes then return; end if;
         Copy_Bytes (DER, Pos, Sig_Len, C.Sig_Buf, C.Sig_Buf_Len);
         if C.Sig_Buf_Len /= Sig_Len then return; end if;
         Pos := Pos + Sig_Len;
         if Pos /= DER'Last + 1 then return; end if;
      end;

      C.Valid_Flag := True;
      if not Spans_Valid (C, DER'Last) then
         C.Valid_Flag := False;
         return;
      end if;
      V  := C;
      OK := True;
   end Parse;

   ----------------------------------------------------------------------------
   --  Lookup
   ----------------------------------------------------------------------------

   procedure Lookup
     (DER             : in     Byte_Seq;
      V               : in     CRL_View;
      Serial          : in     Byte_Seq;
      Found           :    out Boolean;
      Revocation_Date :    out Date_Time;
      Has_Reason      :    out Boolean;
      Reason          :    out Natural)
   is
      Pos   : N32;
      R_End : N32;
      OK    : Boolean := True;
      S_Len : constant N32 := N32 (Serial'Length);
   begin
      Found           := False;
      Revocation_Date := (others => 0);
      Has_Reason      := False;
      Reason          := 0;

      if not V.S_Revoked.Present then return; end if;
      Pos   := V.S_Revoked.First;
      R_End := V.S_Revoked.Last + 1;

      while OK and then Pos < R_End loop
         pragma Loop_Invariant (Pos <= DER'Last);
         pragma Loop_Invariant (R_End <= DER'Last + 1);
         pragma Loop_Variant (Increases => Pos);
         declare
            E_Serial : Span;
            E_Date   : Date_Time;
            E_HasR   : Boolean;
            E_Reason : Natural;
            E_Crit    : Boolean;
            E_Has_Ext : Boolean;
         begin
            Parse_Entry (DER, Pos, E_Serial, E_Date, E_HasR, E_Reason,
                         E_Crit, E_Has_Ext, OK);
            if not OK then return; end if;
            if Pos > R_End then return; end if;

            if Span_Length (E_Serial) = S_Len then
               declare
                  Same : Boolean := True;
               begin
                  for I in N32 range 0 .. S_Len - 1 loop
                     pragma Loop_Invariant (I < S_Len);
                     if DER (E_Serial.First + I) /= Serial (Serial'First + I) then
                        Same := False;
                        exit;
                     end if;
                  end loop;
                  if Same then
                     Found           := True;
                     Revocation_Date := E_Date;
                     Has_Reason      := E_HasR;
                     Reason          := E_Reason;
                     return;
                  end if;
               end;
            end if;
         end;
      end loop;
   end Lookup;

end X509.CRL;

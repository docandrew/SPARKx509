--  X509.Names — Hostname matching, issuer comparison, name constraints
--
--  All functions that compare certificate names against hostnames,
--  other certificates, or name constraint subtrees.

package X509.Names with
   SPARK_Mode => On
is
   function Matches_Hostname
     (Cert     : Certificate;
      DER      : Byte_Seq;
      Hostname : String) return Boolean
   with Pre  => DER'First = 0 and DER'Last < N32'Last,
        Post => (if Matches_Hostname'Result then
                   Is_Valid (Cert)
                   and then Hostname'Length > 0
                   and then (for all I in Hostname'Range =>
                               Hostname (I) /= '*'
                               and then Hostname (I) >= '!'
                               and then Hostname (I) <= '~'));

   --  CABF BR 7.1.4.3: if the cert has a Subject CN, it must be a
   --  byte-for-byte copy of a SAN dNSName or iPAddress value.
   --  Returns True if CN is absent, or if CN matches a SAN entry.
   function CN_In_SAN
     (Cert : Certificate;
      DER  : Byte_Seq) return Boolean
   with Pre => DER'First = 0 and DER'Last < N32'Last;

   --  RFC 5280 §4.2.1.9: Self-issued cert (issuer == subject byte-equal).
   function Is_Self_Issued
     (Cert : Certificate;
      DER  : Byte_Seq) return Boolean
   with Pre => DER'First = 0 and DER'Last < N32'Last;

   --  CABF 7.1.2.1.3: AKI keyIdentifier must be byte-equal to SKI.
   function AKI_Matches_SKI
     (Cert : Certificate;
      DER  : Byte_Seq) return Boolean
   with Pre => DER'First = 0 and DER'Last < N32'Last;

   --  RFC 5280 §7.1: Semantic DN equality on raw Name content spans.
   function DN_Spans_Equal
     (A_DER : Byte_Seq;
      A     : Span;
      B_DER : Byte_Seq;
      B     : Span) return Boolean
   with Pre  => A_DER'First = 0 and A_DER'Last < N32'Last
                and B_DER'First = 0 and B_DER'Last < N32'Last,
        Post => (if DN_Spans_Equal'Result then
                   A.Present and then B.Present
                   and then A.First <= A.Last and then A.Last <= A_DER'Last
                   and then B.First <= B.Last and then B.Last <= B_DER'Last);

   --  RFC 5280 §7.1: Issuer DN matching with semantic normalization.
   function Issuer_Matches
     (Cert       : Certificate;
      Cert_DER   : Byte_Seq;
      Issuer     : Certificate;
      Issuer_DER : Byte_Seq) return Boolean
   with Pre  => Cert_DER'First = 0 and Cert_DER'Last < N32'Last
                and Issuer_DER'First = 0 and Issuer_DER'Last < N32'Last,
        Post => (if Issuer_Matches'Result then
                   Issuer_Raw (Cert).Present
                   and then Subject_Raw (Issuer).Present);

   --  RFC 5280 §4.2.1.10: Name constraints satisfaction.
   --  Requires Name_Constraints_Vetted (established once by X509.Parse).
   function Satisfies_Name_Constraints
     (Cert           : Certificate;
      Cert_DER       : Byte_Seq;
      Issuer         : Certificate;
      Issuer_DER     : Byte_Seq;
      Force_Check_CN : Boolean := False) return Boolean
   with Pre  => Cert_DER'First = 0 and then Cert_DER'Last < N32'Last
                and then Issuer_DER'First = 0 and then Issuer_DER'Last < N32'Last
                and then Spans_Valid (Cert, Cert_DER'Last)
                and then Spans_Valid (Issuer, Issuer_DER'Last)
                and then Name_Constraints_Vetted (Issuer_DER, Issuer),
        Post => (if Satisfies_Name_Constraints'Result then
                   not (Has_Name_Constraints (Issuer)
                        and then (Has_Bad_Ext_Content (Issuer)
                                  or else Has_Bad_DER (Issuer)
                                  or else (not Has_Permitted_Subtrees (Issuer)
                                           and then not Has_Excluded_Subtrees (Issuer))))
                   and then NC_Subtrees_Valid (Issuer_DER, Issuer));

end X509.Names;

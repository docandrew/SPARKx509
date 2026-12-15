--  X509.Parser — DER certificate parsing
--
--  Parses a DER-encoded X.509 certificate into a Certificate record.
--  All sub-procedures (name parsing, extension parsing, etc.) are
--  internal to the body.

package X509.Parser with
   SPARK_Mode => On
is
   procedure Parse_Certificate
     (DER  : in     Byte_Seq;
      Cert :    out Certificate;
      OK   :    out Boolean)
   with Pre  => DER'First = 0 and DER'Last < N32'Last,
        Post => (if OK then
                   Is_Valid (Cert)
                   and then Spans_Valid (Cert, DER'Last)
                   and then SAN_Count (Cert) <= Max_SANs
                   and then IP_SAN_Count (Cert) <= Max_SANs
                   and then PK_Length (Cert) <= Max_PK_Bytes
                   and then Sig_Length (Cert) <= Max_Sig_Bytes
                   and then Is_Valid_Date_Time (Not_Before (Cert))
                   and then Is_Valid_Date_Time (Not_After (Cert))
                   and then Name_Constraints_Vetted (DER, Cert)
                   and then (PK_Algorithm (Cert) = Algo_Unknown
                             or else Is_Valid_PK_Algorithm (PK_Algorithm (Cert)))
                   and then (Sig_Algorithm (Cert) = Algo_Unknown
                             or else Is_Valid_Sig_Algorithm (Sig_Algorithm (Cert)))
                   and then (Sig_Algorithm_2 (Cert) = Algo_Unknown
                             or else Is_Valid_Sig_Algorithm (Sig_Algorithm_2 (Cert)))
                   and then (if Has_Unhandled_Critical_Policy (Cert) then
                               Has_Unknown_Critical_Extension (Cert)));

end X509.Parser;

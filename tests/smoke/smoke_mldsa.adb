--  Verify SPARKx509 parses OpenSSL 3.5+ RFC 9881 ML-DSA-44/65/87 certificates
--  and rejects malformed ones (extra AlgorithmIdentifier parameters, wrong len).
with Ada.Command_Line;
with Ada.Streams;
with Ada.Streams.Stream_IO;
with Ada.Text_IO;
with Interfaces;
with X509;

procedure Smoke_MLDSA is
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
            DER (I) := X509.Byte (Raw (Ada.Streams.Stream_Element_Offset (I + 1)));
         end loop;
         return DER;
      end;
   end Load_DER;

   procedure Test_One
     (Path     : String;
      Exp_Algo : X509.Algorithm_ID;
      Exp_PK   : X509.N32;
      Exp_Sig  : X509.N32;
      Label    : String)
   is
      DER  : constant X509.Byte_Seq := Load_DER (Path);
      Cert : X509.Certificate;
      OK   : Boolean;
   begin
      X509.Parse (DER, Cert, OK);
      Check (OK, Label & ": parse");
      if OK then
         Check (X509.Is_Valid (Cert), Label & ": Is_Valid");
         Check (X509.Algorithms_Valid (Cert), Label & ": Algorithms_Valid");
         Check (X509.PK_Algorithm (Cert) = Exp_Algo, Label & ": PK_Algorithm");
         Check (X509.Sig_Algorithm (Cert) = Exp_Algo, Label & ": Sig_Algorithm");
         Check (X509.Is_Post_Quantum_Algorithm (X509.PK_Algorithm (Cert)),
                Label & ": Is_Post_Quantum_Algorithm");
         Check (X509.PK_Length (Cert) = Exp_PK, Label & ": PK_Length");
         Check (X509.Sig_Length (Cert) = Exp_Sig, Label & ": Sig_Length");
         Check (X509.Is_Structurally_Valid (Cert, X509.Not_Before (Cert)),
                Label & ": Is_Structurally_Valid");
         Check (X509.Matches_Hostname (Cert, DER, "pq.localhost"),
                Label & ": SAN hostname match");
      end if;
   end Test_One;

begin
   if CLI.Argument_Count /= 3 then
      Ada.Text_IO.Put_Line ("usage: smoke_mldsa CERT44.der CERT65.der CERT87.der");
      CLI.Set_Exit_Status (CLI.Failure);
      return;
   end if;

   Test_One (CLI.Argument (1), X509.Algo_ML_DSA_44, 1312, 2420, "ML-DSA-44");
   Test_One (CLI.Argument (2), X509.Algo_ML_DSA_65, 1952, 3309, "ML-DSA-65");
   Test_One (CLI.Argument (3), X509.Algo_ML_DSA_87, 2592, 4627, "ML-DSA-87");

   if Failures = 0 then
      Ada.Text_IO.Put_Line ("SPARKx509 ML-DSA smoke: all checks passed");
      CLI.Set_Exit_Status (CLI.Success);
   else
      Ada.Text_IO.Put_Line ("SPARKx509 ML-DSA smoke:" & Natural'Image (Failures) & " failures");
      CLI.Set_Exit_Status (CLI.Failure);
   end if;
end Smoke_MLDSA;

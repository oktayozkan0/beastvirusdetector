/*
    Debug: FlingStealer_FakeBorlndmm_EncryptedRdata neden eslesmiyor?
    Her rule tek bir kosulu test eder; console.log degerleri yazdirir.
    Calistirma:  yara64.exe -s yara_debug.yar .\borlndmm.dll
*/
import "pe"
import "math"
import "console"

rule D0_always_matches      { condition: true }
rule D1_ver_FileDescription { strings: $a = "Borland Memory Manager" wide condition: $a }
rule D2_ver_OriginalName    { strings: $a = "BORLNMM.DLL" wide nocase condition: $a }
rule D3_is_dll_64           { condition: pe.is_dll() and pe.is_64bit() }
rule D4_rich_header         { condition: console.log("rich_signature.length=", pe.rich_signature.length) and pe.rich_signature.length > 0 }

rule D5_sections
{
    condition:
        for all i in (0 .. pe.number_of_sections - 1) : (
            console.log(pe.sections[i].name) and
            console.log("  raw_size=", pe.sections[i].raw_data_size) and
            console.log("  entropy=", math.entropy(pe.sections[i].raw_data_offset, pe.sections[i].raw_data_size))
        )
}

rule D6_rdata_entropy
{
    condition:
        for any s in pe.sections : (
            s.name == ".rdata" and s.raw_data_size > 1000000
            and math.entropy(s.raw_data_offset, s.raw_data_size) > 7.8
        )
}

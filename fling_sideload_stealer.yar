/*
    FLiNG-trainer kılığındaki infostealer - DLL sideloading loader'ı
    v1: sadece loader (sahte borlndmm.dll) için. Payload dump edilince v2 eklenecek.

    Zincir:
      Fling-Standalone*.zip
        -> ABRStandaloneExecutable.exe  (ACCA software S.p.A. imzalı, meşru, Delphi)
        -> borlndmm.dll                 (SAHTE: MSVC derlenmiş, imzasız, ~78 MB şişirilmiş)
*/

import "pe"
import "math"

rule FlingStealer_FakeBorlndmm_Loader
{
    meta:
        description = "Sahte borlndmm.dll: Borland export isimlerini taklit eden ama process injection API'leri import eden 64-bit DLL"
        sha256      = "2420f89b6c802928ffadd4b5b462f3bc4dda4b779794787d3493b3fa1f9c7a42"
        date        = "2026-11-30"

    condition:
        uint16(0) == 0x5A4D
        and pe.is_dll()
        and pe.is_64bit()
        // Borland bellek yöneticisinin export isimlerini taklit ediyor
        and pe.exports("@Borlndmm@SysGetMem$qqri")
        and pe.exports("@Borlndmm@SysFreeMem$qqrpv")
        // Gerçek bir memory manager bunlara asla ihtiyaç duymaz
        and pe.imports("kernel32.dll", "CreateRemoteThread")
        and pe.imports("kernel32.dll", "AddVectoredExceptionHandler")
}

rule FlingStealer_FakeBorlndmm_Bloated
{
    meta:
        description = "Borland DLL'i gibi görünüp sıfırlarla şişirilmiş overlay taşıyan DLL (AV/sandbox boyut limitini aşmak için)"
        sha256      = "2420f89b6c802928ffadd4b5b462f3bc4dda4b779794787d3493b3fa1f9c7a42"
        date        = "2026-11-30"

    condition:
        uint16(0) == 0x5A4D
        and pe.is_dll()
        and pe.exports("@Borlndmm@SysGetMem$qqri")
        and pe.number_of_signatures == 0
        and pe.overlay.size > 20000000
        // overlay'in başı neredeyse tamamen sıfır
        and math.entropy(pe.overlay.offset, 65536) < 1.0
}

rule FlingStealer_FakeBorlndmm_EncryptedRdata
{
    meta:
        description = "Borland sürüm bilgisi taşıyan ama .rdata'sında şifreli payload (entropy ~8) olan DLL"
        sha256      = "2420f89b6c802928ffadd4b5b462f3bc4dda4b779794787d3493b3fa1f9c7a42"
        date        = "2026-11-30"

    strings:
        $ver1 = "Borland Memory Manager" wide
        $ver2 = "BORLNMM.DLL" wide

    condition:
        uint16(0) == 0x5A4D
        and pe.is_dll()
        and pe.is_64bit()
        and all of ($ver*)
        // Borland linker Rich header üretmez; MSVC üretir -> sahte sürüm bilgisi
        and pe.rich_signature.length > 0
        and for any s in pe.sections : (
            s.name == ".rdata"
            and s.raw_data_size > 1000000
            and math.entropy(s.raw_data_offset, s.raw_data_size) > 7.8
        )
}

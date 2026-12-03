/*
   .NET loader heuristics.

   Commodity stealers and RATs are increasingly shipped as managed (.NET) loaders that carry
   their real payload encrypted inside the assembly. The payload cannot be matched statically,
   but the loader can: these rules identify managed assemblies and the shape of an embedded
   encrypted payload.

   A note on where the payload lives, because it is easy to look in the wrong place: in the
   samples these rules were built from, the encrypted payload is embedded in the managed
   IL/metadata inside the .text section, NOT in a PE resource. A pe.resources test finds
   nothing. The discriminator is .text entropy.

   Thresholds were measured, not guessed, across a set of recent MalwareBazaar .NET loaders:
   crypted loaders sat at .text entropy 7.15-7.18 while clean managed code sat at 5.85-6.51.
   The rule is set at 7.0.

   Scoring note for Assemblyline users: `category` drives the heuristic, so INFO scores ~1 and
   TECHNIQUE ~100. DotNet_Assembly is deliberately INFO -- being a .NET assembly is not a
   verdict. It is kept as its own named rule so that downstream automation has a stable handle
   to match on, since a PE imphash is not available in every schema.

   Known limitation: DotNet_Encrypted_Payload_Blob has been validated against native PEs
   (0 false positives) but NOT against a corpus of benign obfuscated or single-file-bundled
   .NET, where compressed payloads could raise .text entropy legitimately. It is scored as a
   technique rather than as malware for that reason.
*/

import "pe"
import "math"

rule DotNet_Assembly
{
    meta:
        version = "1.0"
        author = "security-penguin"
        description = "Identifies a managed (.NET/CLR) PE assembly. Identification only, not a verdict."
        date = "2026-12-03"
        reference1 = "https://learn.microsoft.com/en-us/windows/win32/debug/pe-format#optional-header-data-directories-image-only"
        triage_description = "File is a .NET assembly."
        triage_score = 0
        category = "INFO"
        status = "RELEASED"
        sharing = "TLP:CLEAR"
        source = "security-penguin"
    condition:
        uint16(0) == 0x5A4D and
        pe.data_directories[pe.IMAGE_DIRECTORY_ENTRY_COM_DESCRIPTOR].virtual_address != 0 and
        pe.data_directories[pe.IMAGE_DIRECTORY_ENTRY_COM_DESCRIPTOR].size != 0
}

rule DotNet_Encrypted_Payload_Blob
{
    meta:
        version = "1.0"
        author = "security-penguin"
        description = "Managed assembly whose .text section carries an encrypted blob: crypter/loader shape."
        date = "2026-12-03"
        reference1 = "Measured: crypted .NET loaders at .text entropy 7.15-7.18 vs 5.85-6.51 for clean managed code"
        triage_description = "Managed assembly with an encrypted payload embedded in IL. Candidate for unpacking before further static analysis."
        triage_score = 5
        category = "TECHNIQUE"
        status = "RELEASED"
        sharing = "TLP:CLEAR"
        malware_type = "LOADER"
        actor_type = "CRIMEWARE"
        source = "security-penguin"
    condition:
        DotNet_Assembly and
        for any i in (0..pe.number_of_sections - 1) : (
            pe.sections[i].name == ".text" and
            pe.sections[i].raw_data_size > 50000 and
            math.entropy(pe.sections[i].raw_data_offset, pe.sections[i].raw_data_size) >= 7.0
        )
}

rule DotNet_Obfuscator_Marker
{
    meta:
        version = "1.0"
        author = "security-penguin"
        description = "Managed assembly bearing a known .NET obfuscator or protector marker."
        date = "2026-12-03"
        triage_description = "Managed assembly processed by a named obfuscator. Benign software uses these too; treat as context."
        triage_score = 5
        category = "TECHNIQUE"
        status = "RELEASED"
        sharing = "TLP:CLEAR"
        source = "security-penguin"
    strings:
        $confuser1 = "ConfusedByAttribute" ascii wide
        $confuser2 = "ConfuserEx" ascii wide
        $smart     = "SmartAssembly.Attributes" ascii wide
        $eaz       = "Eazfuscator.NET" ascii wide
        $babel     = "BabelObfuscatorAttribute" ascii wide
        $dotfus    = "DotfuscatorAttribute" ascii wide
        $agile     = "Agile.NET" ascii wide
    condition:
        DotNet_Assembly and any of them
}

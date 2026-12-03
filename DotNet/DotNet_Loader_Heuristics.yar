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

   False positives were checked against known-good managed assemblies, not just against native
   PEs. Newtonsoft.Json, Serilog, Dapper, System.Text.Json and System.Private.CoreLib all land
   at .text entropy 5.93-6.61 and none matches DotNet_Encrypted_Payload_Blob. That set
   deliberately includes System.Private.CoreLib (14 MB, ReadyToRun, with native code compiled
   in) because it is the most plausible way a legitimate assembly reaches high entropy -- it
   measures 6.48.

   So the threshold sits in a real gap: 6.61 below it, 7.15 above, roughly 0.4 of margin either
   side.

   Single-file bundles were also tested and are structurally out of scope. A .NET single-file
   publish produces a NATIVE apphost executable with the managed assemblies appended as a
   bundle, so it carries no COM descriptor and is not a managed PE: self-contained,
   self-contained + ReadyToRun and framework-dependent single-file builds all fail the
   DotNet_Assembly gate, and their .text measures 6.35-6.42 in any case. That is worth knowing
   in both directions -- it means these rules cannot see INSIDE a single-file bundle either, so
   a malicious bundle is a false NEGATIVE here and would need the bundle extracted first.

   Remaining limitation: deliberately obfuscated commercial software is still untested, and
   could compress a payload into .text legitimately. The rule stays scored as a technique rather
   than as malware for that reason -- it should add context, not reach a verdict on its own.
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
        reference1 = "Measured: crypted .NET loaders at .text entropy 7.15-7.18; clean managed code 5.85-6.61 (incl. ReadyToRun System.Private.CoreLib at 6.48)"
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

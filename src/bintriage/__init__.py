"""bintriage — triage any binary in seconds. Zero dependencies."""
from .analysis import capabilities, entropy, extract_strings, hashes, imphash
from .analysis_extra import detect_string_language, entropy_series, xor_bruteforce
from .analysis_v3 import (carve_embedded, find_encoded_strings,
                          find_functions, fuzzy_diff, impfuzzy, ssdeep_compare,
                          ssdeep_hash)
from .compare import compare_reports
from .deep_extra import elf_deep, pe_deep
from .diff import diff_binaries, diff_bytes
from .extra import collect_analysis_summary, collect_deep, collect_extra
from .formats import detect, parse
from .formats_extra import (detect_dotnet, detect_format_extra, list_archive,
                            parse_dex, parse_java_class, parse_wasm)
from .scan import BUILTIN_SIGNATURES, compile_pattern, scan
from .structparse import parse_struct
from .yara_lite import YaraLiteError, match_rules, parse_yara_rules

__version__ = "0.4.0"
__all__ = ["__version__", "parse", "detect", "entropy", "extract_strings",
           "hashes", "imphash", "capabilities", "diff_binaries", "diff_bytes", "compare_reports",
           "scan", "compile_pattern", "BUILTIN_SIGNATURES", "parse_struct",
           "collect_extra", "collect_deep", "collect_analysis_summary",
           "entropy_series", "detect_string_language", "xor_bruteforce",
           "parse_yara_rules", "match_rules", "YaraLiteError",
           # v0.3 formats
           "parse_wasm", "parse_java_class", "parse_dex", "detect_dotnet",
           "list_archive", "detect_format_extra",
           # v0.3 deep dive
           "pe_deep", "elf_deep",
           # v0.3 analysis (heuristic/subset — see module docstrings)
           "find_functions", "ssdeep_hash", "ssdeep_compare", "impfuzzy",
           "find_encoded_strings", "carve_embedded", "fuzzy_diff"]

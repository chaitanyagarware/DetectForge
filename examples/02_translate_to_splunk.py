"""Translate Sigma YAML to Splunk SPL."""

from detectforge.translators.sigma_to_splunk import SplunkTranslator

SIGMA = """title: PowerShell Encoded Command
status: experimental
logsource:
  product: windows
  category: process_creation
detection:
  selection:
    CommandLine|contains: -EncodedCommand
  condition: selection
falsepositives:
  - Administrative scripts
level: high
tags:
  - attack.t1059.001
"""

print(SplunkTranslator().translate(SIGMA))

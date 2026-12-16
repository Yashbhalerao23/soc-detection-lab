# Collect and archive local files (T1005)

**Tactic:** Collection

## Test (isolated lab only)
```
Invoke-AtomicTest T1005 -TestNumber 1
```

## Detection (SPL)
```spl
index=wineventlog sourcetype="*PowerShell*" (EventCode=4104 OR EventID=4104) "*Compress-Archive*" earliest=-30m
| rex field=_raw "<ScriptBlockText>(?<ScriptBlock>.*?)</ScriptBlockText>"
| eval ScriptText=coalesce(ScriptBlock, _raw)
| rex field=ScriptText max_match=0 "(?<ZipFile>[^\s\"'<>]+\.zip)"
| where isnotnull(ZipFile)
| table _time host ZipFile
```

## Finding
Script block logging captured a script that collects .doc, .docx and .txt files into data.zip.

## Evidence
![attack](../screenshots/09-data-collection-attack.png)

![splunk-script](../screenshots/09-data-collection-splunk-script.png)

![splunk-zip](../screenshots/09-data-collection-splunk-zip.png)

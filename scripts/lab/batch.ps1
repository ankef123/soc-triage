param([string[]]$Datasets=@('dev','pilot','DS-01','DS-02','DS-07','DS-11','DS-11b'),[string]$Tag='run1',[string]$Sid='')
$ErrorActionPreference='Stop'
if($Tag -notmatch '^[a-zA-Z0-9_-]+$'){throw "invalid tag"}
$raw=& ssh -o StrictHostKeyChecking=yes -o UpdateHostKeys=no socadmin@192.168.238.20 'cat lab5/pki/reader.secret'
if($LASTEXITCODE -ne 0 -or !$raw){throw "SSH failed"}
$cred=ConvertTo-SecureString -String $raw -AsPlainText -Force
$raw=$null
try{
 foreach($ds in $Datasets){
    $page=if($ds.StartsWith("control")){10}elseif($ds -eq 'replay'){1}else{3}
    & "$PSScriptRoot/diagnostic.ps1" -Set $ds -PageSize $page -CredentialSecret $cred -OutFile "evidence/task5/$Tag-$ds.json" -WebhookSid $Sid
 }
}finally{$cred.Dispose()}

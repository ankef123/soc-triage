# PowerShell 7.5+. Run from repository root.
param([ValidateSet("dev11","pilot11","dev","pilot","DS-01","DS-02","DS-07","DS-11","DS-11b","control_a","control_b","replay")][string]$Set="dev",
 [int]$PageSize=3,[int]$Timeout=90,[string]$WebhookSid="",[string]$OutFile="",[securestring]$CredentialSecret,[switch]$FromVM,[switch]$Preflight)
$ErrorActionPreference="Stop"
$cfg=Get-Content "$PSScriptRoot/lab.json" -Raw|ConvertFrom-Json
if($PageSize -lt 1 -or $PageSize -gt 1000 -or $Timeout -lt 1){throw "bounds"}
if($cfg.api -ne "https://192.168.238.20:8089" -or $cfg.vm -ne '192.168.238.20'){throw "unapproved target"}
$policy=[Security.Cryptography.X509Certificates.X509ChainPolicy]::new()
$policy.TrustMode="CustomRootTrust"
$policy.RevocationMode="NoCheck" # offline lab CA has no CRL
$ca=[Security.Cryptography.X509Certificates.X509Certificate2]::CreateFromPem((Get-Content $cfg.ca -Raw))
if($ca.GetCertHashString([Security.Cryptography.HashAlgorithmName]::SHA256) -ne '4AD7BBF99A1C7DAF12E44788D876EEA605AC59DE16C862C1BC808D85B75C8E68'){throw 'CA mismatch'}
$null=$policy.CustomTrustStore.Add($ca)
$handler=[System.Net.Http.SocketsHttpHandler]::new()
$handler.UseProxy=$false
$handler.AllowAutoRedirect=$false
$handler.SslOptions.CertificateChainPolicy=$policy
$client=[System.Net.Http.HttpClient]::new($handler)
$client.Timeout=[TimeSpan]::FromSeconds(15)
$log=[Collections.Generic.List[object]]::new()
function Send-LabRequest([string]$Route,[hashtable]$Fields=$null){
  if(!$Route.StartsWith('/services')){throw "route"}
  if($null -eq $Fields){
    $sep=if($Route.Contains('?')){'&'}else{'?'}
    $res=$client.GetAsync($cfg.api+$Route+$sep+'output_mode=json').GetAwaiter().GetResult()
  } else {
    $values=[Collections.Generic.Dictionary[string,string]]::new()
    $values.Add("output_mode","json")
    foreach($k in $Fields.Keys){$values.Add($k,[string]$Fields[$k])}
    $content=[System.Net.Http.FormUrlEncodedContent]::new($values)
    $res=$client.PostAsync($cfg.api+$Route,$content).GetAwaiter().GetResult()
  }
  $body=$res.Content.ReadAsStringAsync().GetAwaiter().GetResult()
  if(!$res.IsSuccessStatusCode){throw "HTTP $([int]$res.StatusCode) $Route"}
  return ($body|ConvertFrom-Json -AsHashtable -DateKind String)
}
function Invoke-LabSearch([string]$Name,[string]$Query,[string]$Existing=""){
  $w=[Diagnostics.Stopwatch]::StartNew()
  $entry=[ordered]@{name=$Name;set=$Set;earliest=$lo;latest=$hi;utc=[datetime]::UtcNow.ToString("o");status="error";pages=0;rows=0}
  try {
    if($Existing){$sid=$Existing}
    else{
      if(!$Query.StartsWith('|')){$Query="search "+$Query}
      $sid=(Send-LabRequest '/servicesNS/lab_reader/soc_lab/search/jobs' @{search=$Query;earliest_time=$lo;latest_time=$hi;exec_mode="normal"}).sid
    }
    if($sid -notmatch '^[A-Za-z0-9._:-]+$'){throw "invalid SID"}
    $entry.sid=$sid
    do{
      if($w.Elapsed.TotalSeconds -gt $Timeout){throw "poll timeout"}
      $s=(Send-LabRequest "/services/search/jobs/$sid").entry[0].content
      if($s.dispatchState -in 'FAILED','QUIT','BAD_INPUT_CANCEL','INTERNAL_CANCEL','USER_CANCEL'){throw "job $($s.dispatchState)"}
      if($s.dispatchState -eq "DONE"){break}
      Start-Sleep -Milliseconds 250
    }while($true)
    $total=[int]$s.resultCount
    $entry.search_seconds=$s.runDuration
    $all=[Collections.Generic.List[object]]::new()
    do{
      if($w.Elapsed.TotalSeconds -gt $Timeout){throw "pagination timeout"}
      $page=Send-LabRequest "/services/search/v2/jobs/$sid/results?count=$PageSize&offset=$($all.Count)"
      $entry.pages++
      foreach($row in $page.results){$all.Add($row)}
      if(!$page.results.Count -and $all.Count -lt $total){throw "truncated response"}
    }while($all.Count -lt $total)
    if($total -ne $all.Count){throw "row count mismatch"}
    $entry.rows=$total
    if($Name -eq "DET-03" -and $Set -in "dev11","pilot11"){
        $entry.reasons=@($all|ForEach-Object {[ordered]@{namespace=$_.namespace;reason=$_.reason}})
    }
    if($Name -like 'DET-*' -or $Name -eq 'webhook'){
      $keys=foreach($r in $all){
        $tuple=foreach($k in 'rule_id','rule_version','dataset_id','namespace','tenant','user_id','src_ip','start','end','sign_in_id','host_id','detection_id'){[string]$r[$k]}
        $key=[Convert]::ToHexString([Security.Cryptography.SHA256]::HashData([Text.Encoding]::UTF8.GetBytes(($tuple|ConvertTo-Json -Compress))))
        [ordered]@{key=$key;namespace=$r.namespace;rule_id=$r.rule_id}
      }
      $entry.keys=@($keys)
      $entry.duplicates=$all.Count-@($keys.key|Where-Object {$_}|Sort-Object -Unique).Count
    }
    if($total){
      $entry.status="ok"
      $entry.example=[ordered]@{}
      foreach($k in $all[0].Keys){
        if($k -in 'rule_id','rule_version','dataset_id','failure_count','distinct_users','reason','start','end','event_time','status','action','kind','count','present','first','last','unique_ids','time_errors','index','sourcetype','records','n_users','n_ip','n_device','n_file','n_process','n_status','n_ids','n_app','n_tenant','n_host'){$entry.example[$k]=$all[0][$k]}
        else{$entry.example[$k]="[redacted]"}
      }
      if($Name -eq 'quality'){$entry.stats=$all.ToArray()}
    }else{$entry.status="empty"}
  } catch {$entry.error=$_.Exception.Message.Split([char]10)[0]}
  $entry.elapsed_ms=$w.ElapsedMilliseconds
  $log.Add($entry)
  Write-Host "$Name $($entry.status) rows=$($entry.rows) pages=$($entry.pages) ms=$($entry.elapsed_ms) $($entry.error)"
}
try{
  $res=$client.GetAsync($cfg.web+"/").GetAwaiter().GetResult()
  $log.Add(@{web=[int]$res.StatusCode;tls="private CA + IP";utc=[datetime]::UtcNow.ToString('o')})
  $login=$client.GetAsync($cfg.web+"/en-US/account/login").GetAwaiter().GetResult()
  $log.Add(@{login_page=[int]$login.StatusCode;body_bytes=$login.Content.Headers.ContentLength})
  if($CredentialSecret){$secret=[Net.NetworkCredential]::new("",$CredentialSecret).Password} elseif($FromVM){
    $secret=& ssh -o StrictHostKeyChecking=yes -o UpdateHostKeys=no -p $cfg.ssh "socadmin@$($cfg.vm)" "cat lab5/pki/reader.secret"
    if($LASTEXITCODE -ne 0 -or !$secret){throw "SSH failed"}
  }else{$secret=Read-Host "lab_reader" -MaskInput}
  $token=[Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes("lab_reader:"+$secret))
  $client.DefaultRequestHeaders.Authorization=[Net.Http.Headers.AuthenticationHeaderValue]::new("Basic",$token)
  $secret=$token=$null
  $who=(Send-LabRequest '/services/authentication/current-context').entry[0].content
  if($who.username -ne 'lab_reader'){throw "identity"}
  $log.Add(@{identity=$who.username;roles=$who.roles})
  try{$null=Send-LabRequest '/services/authorization/roles';$log.Add(@{role_list="allowed"})}
  catch{$log.Add(@{role_list=$_.Exception.Message})}
  try{$null=Send-LabRequest '/services/licenser/licenses';$log.Add(@{license_list="allowed"})}
  catch{$log.Add(@{license_list=$_.Exception.Message})}
  try{$null=Send-LabRequest '/services/server/settings';$log.Add(@{server_settings="allowed"})}
  catch{$log.Add(@{server_settings=$_.Exception.Message})}
  if($Preflight){return}
  $audit=$Set -in 'dev11','pilot11'
  if($audit){
    $m=Get-Content "datasets/model/v1.1/$Set/manifest.json" -Raw | ConvertFrom-Json
    $lo=$m.earliest; $hi=$m.latest
  }elseif($Set.StartsWith('DS-')){
    $q=(Get-Content evidence/task5/quality.json -Raw|ConvertFrom-Json -DateKind String).$Set
    $lo=([datetimeoffset]::Parse($q.first)).ToUnixTimeSeconds()-1
    $hi=([datetimeoffset]::Parse($q.last)).ToUnixTimeSeconds()+2
  }elseif($Set -eq 'replay'){$hi=[datetimeoffset]::UtcNow.ToUnixTimeSeconds()+1;$lo=$hi-1800}
  else{$m=(Get-Content datasets/manifests/sets.json -Raw|ConvertFrom-Json).$Set;$lo=$m.earliest;$hi=$m.latest}
  if($WebhookSid){Invoke-LabSearch "webhook" "" $WebhookSid}
  $base='(index=lab_auth OR index=lab_auth_model OR index=lab_endpoint OR index=lab_endpoint_model) dataset_id="'+$Set+'"'
  Invoke-LabSearch 'quality' ($base+' | eval skew=if(abs(_time-tonumber(ts))>0.001,1,0) | stats count dc(event_id) AS unique_ids min(_time) AS first max(_time) AS last sum(skew) AS time_errors count(user_id) AS n_users count(src_ip) AS n_ip count(device) AS n_device count(file_hash) AS n_file count(process_guid) AS n_process count(status) AS n_status count(sign_in_id) AS n_ids count(app) AS n_app count(tenant) AS n_tenant count(host_id) AS n_host by index sourcetype')
  foreach($n in 1..4){
    $id="DET-0$n"
    $rulePath=if($audit){"detections/v1.1/$id.spl"}else{"detections/$id.spl"}
    $spl=(Get-Content $rulePath -Raw).Trim().Replace('dataset_id="dev"',('dataset_id="'+$Set+'"'))
    if($audit){$spl=$spl.Replace('dataset_id="dev11"',('dataset_id="'+$Set+'"'))}
    Invoke-LabSearch $id $spl
  }
  if($Set -in 'dev','pilot'){
    Invoke-LabSearch 'history' ($base+' kind=login | table namespace user_id sign_in_id status src_ip app device event_time')
    Invoke-LabSearch 'profiles' ($base+' kind=login | lookup lab_users dataset_id namespace user_id OUTPUT role privileged | stats count count(role) AS present')
    Invoke-LabSearch 'av_assets' ($base+' kind=av_detection | lookup lab_assets dataset_id namespace host_id OUTPUT criticality | stats count count(criticality) AS present')
    Invoke-LabSearch 'endpoint' ($base+' (kind=av_detection OR kind=process) | stats values(kind) AS records values(process_guid) AS process_guid values(detection_id) AS detection_id by namespace host_id file_hash | where mvcount(records)>1')
    foreach($name in 'users','assets','source_coverage','approved_activity','trusted_networks','ti_snapshot'){
      Invoke-LabSearch $name ('| inputlookup lab_'+$name+' | search dataset_id="'+$Set+'"')
    }
    Invoke-LabSearch 'empty' ($base+' kind=absent_fixture')
    Invoke-LabSearch 'forbidden_index' 'index=_internal | head 1 | table index'
    Invoke-LabSearch 'unavailable' '| inputlookup strict=true lab_missing_source'
  }
}finally{
  $client.Dispose()
  if($OutFile){
    if(Test-Path $OutFile){throw "Refusing to overwrite evidence"}
    ConvertTo-Json -InputObject $log.ToArray() -Depth 10 | Set-Content $OutFile
  }
}



$ErrorActionPreference='Stop'
$ProgressPreference='SilentlyContinue'
[Console]::OutputEncoding=[Text.Encoding]::UTF8
$nic=Get-NetAdapter -IncludeHidden | Where-Object { $_.ifIndex -eq [int]$env:LINK_INDEX } | Select-Object -First 1
if (!$nic -or [guid]$nic.InterfaceGuid -ne [guid]$env:LINK_GUID){throw 'Adapter changed. Refresh and try again.'}
$name=[Management.Automation.WildcardPattern]::Escape($nic.Name)
$dir=Join-Path $env:APPDATA 'RustDNS'
$file=Join-Path $dir ('adapter-'+([guid]$nic.InterfaceGuid).ToString()+'.json')
function Read-TuningOptions {
 Get-NetAdapterAdvancedProperty -Name $name -AllProperties -ErrorAction SilentlyContinue | Where-Object {
 $_.RegistryKeyword -match '^\*?(EEE|EnergyEfficientEthernet|InterruptModeration|ITR|ITRRate)$'
 } | ForEach-Object {
 [pscustomobject]@{key=$_.RegistryKeyword;label=$_.DisplayName;value=[string]$_.RegistryValue[0];display=$_.DisplayValue;tunable=([string]$_.RegistryValue[0] -eq '1' -and $_.RegistryKeyword -match '^\*?(EEE|EnergyEfficientEthernet|InterruptModeration)$' -and $_.ValidRegistryValues -contains '0')}
 }
}
$items=@(Read-TuningOptions)
if ($env:LINK_ACTION -eq 'tune'){
 if(Test-Path -LiteralPath $file){throw 'Restore the previous snapshot first.'}
 $changes=@($items|Where-Object tunable)
 if (!$changes.Count){throw 'No supported active option.'}
 [IO.Directory]::CreateDirectory($dir)|Out-Null
 [IO.File]::WriteAllText($file,(ConvertTo-Json -InputObject $changes -Compress))
}
if ($env:LINK_ACTION -in 'tune','restore'){
 $saved=@(Get-Content -LiteralPath $file -Raw -Encoding UTF8|ConvertFrom-Json)
 foreach($prop in $saved){
 if ($prop.key -notmatch '^\*?(EEE|EnergyEfficientEthernet|InterruptModeration)$' -or $prop.value -ne '1' -or !($items.key -contains $prop.key)){throw 'Invalid or outdated snapshot.'}
 $new=if($env:LINK_ACTION -eq 'tune'){'0'}else{'1'}
 $existing=@(Get-NetAdapterAdvancedProperty -Name $name -AllProperties|Where-Object RegistryKeyword -eq $prop.key)
 if ($existing.Count -ne 1){throw 'Unexpected property count.'}
 $existing[0] | Set-NetAdapterAdvancedProperty -RegistryValue $new -NoRestart -Confirm:$false
 }
 $items=@(Read-TuningOptions)
 foreach($prop in $saved){if(($items|Where-Object key -eq $prop.key).value -ne $new){throw 'Readback failed. Snapshot retained.'}}
 if ($env:LINK_ACTION -eq 'restore'){Remove-Item -LiteralPath $file}
}
$routes=@(Get-NetRoute -DestinationPrefix '0.0.0.0/0' -PolicyStore ActiveStore -ErrorAction SilentlyContinue | ForEach-Object {
 $ip=Get-NetIPInterface -InterfaceIndex $_.ifIndex -AddressFamily IPv4
 if($ip.ConnectionState -eq 'Connected'){[pscustomobject]@{name=$_.InterfaceAlias;metric=([int]$_.RouteMetric+[int]$ip.InterfaceMetric);gateway=$_.NextHop}}
})
[pscustomobject]@{items=$items;routes=$routes;snapshot=(Test-Path -LiteralPath $file);mtu=(Get-NetIPInterface -InterfaceIndex $nic.ifIndex -AddressFamily IPv4).NlMtu}|ConvertTo-Json -Depth 5 -Compress
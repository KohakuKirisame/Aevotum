# Drive the installed Chromium windows and their Rust-owned system dialogs with UI Automation.
param([int]$TargetPid, [string]$PlanFile)
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName UIAutomationClient
Add-Type -AssemblyName UIAutomationTypes
Add-Type -AssemblyName System.Windows.Forms
# Common Item Dialogs can expose classic Button and Edit controls as UIA panes.
# Use their Win32 control messages only inside the confirmed Vault file dialog.
Add-Type @"
using System;
using System.Runtime.InteropServices;
public static class VaultDialog {
    [DllImport("user32.dll", CharSet=CharSet.Unicode, SetLastError=true)]
    static extern IntPtr SendMessageTimeout(IntPtr control, uint message, UIntPtr param, IntPtr arg, uint flags, uint timeout, out UIntPtr result);
    public static void TypeFileName(IntPtr edit, string path) {
        UIntPtr result;
        if (SendMessageTimeout(edit, 0x00b1, UIntPtr.Zero, new IntPtr(-1), 2, 3000, out result) == IntPtr.Zero)
            throw new InvalidOperationException("Could not select the dialog file name");
        foreach (char c in path)
            if (SendMessageTimeout(edit, 0x0102, new UIntPtr(c), IntPtr.Zero, 2, 3000, out result) == IntPtr.Zero)
                throw new InvalidOperationException("Could not type the dialog file name");
    }
    [DllImport("user32.dll", SetLastError=true)]
    public static extern bool PostMessage(IntPtr control, uint message, UIntPtr w, IntPtr l);
}
"@
$ui = [System.Windows.Automation.AutomationElement]
$scope = [System.Windows.Automation.TreeScope]
$any = [System.Windows.Automation.Condition]::TrueCondition
$plan = Get-Content -LiteralPath $PlanFile -Raw -Encoding UTF8 | ConvertFrom-Json
function Wait-For($label, [scriptblock]$read) {
    $clock = [Diagnostics.Stopwatch]::StartNew()
    while ($clock.Elapsed.TotalSeconds -lt 18) {
        try { $item = & $read; if ($item) {return $item} }
        catch [System.Windows.Automation.ElementNotAvailableException] { }
        Start-Sleep -Milliseconds 150
    }
    throw "Did not observe $label"
}
$proc = Get-Process -Id $TargetPid
$serviceName = 'aevotum-vault-windows-service.exe'
$expectedService = Join-Path (Split-Path -Parent $proc.Path) ('resources\native\' + $serviceName)
$service = Wait-For 'bundled Rust child process' {
    foreach ($candidate in (Get-CimInstance Win32_Process -Filter "ParentProcessId = $TargetPid AND Name = '$serviceName'")) {
        if ([string]::Equals($candidate.ExecutablePath,$expectedService,[StringComparison]::OrdinalIgnoreCase)) {
            return Get-Process -Id $candidate.ProcessId
        }
    }
}
$servicePid = $service.Id
$expectedUnlock = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
$main = Wait-For 'Vault launch' { $proc.Refresh(); if ($proc.MainWindowHandle -ne 0) { $ui::FromHandle($proc.MainWindowHandle) } }
function Vault-Windows {
    $root = $ui::RootElement
    $cond = [System.Windows.Automation.PropertyCondition]::new($ui::ProcessIdProperty, $TargetPid)
    $root.FindAll($scope::Children, $cond)
}
function Find-Element($name, $button, $edit=$false) {
    foreach ($window in (Vault-Windows)) {
        foreach ($el in $window.FindAll($scope::Descendants, $any)) {
            if (([string]$el.Current.Name).Trim().TrimEnd([char]0x2026) -ceq $name -and
                (!$button -or $el.Current.ControlType -in @([System.Windows.Automation.ControlType]::Button,[System.Windows.Automation.ControlType]::CheckBox,[System.Windows.Automation.ControlType]::RadioButton)) -and
                (!$edit -or $el.Current.ControlType -eq [System.Windows.Automation.ControlType]::Edit)) {return $el}
        }
    }
}
function Find-AccountSelector($name, $id) {
    $labels = [System.Windows.Automation.ControlType]
    foreach ($window in (Vault-Windows)) {
        foreach ($el in $window.FindAll($scope::Descendants, $any)) {
            $c = $el.Current
            if (!$c.IsEnabled -or ($c.Name -cne $name -and $c.AutomationId -cne $id)) {continue}
            # The visible text label precedes the select and has the same accessible name.
            if ($c.ControlType -in @($labels::ComboBox, $labels::List) -or
                $el.GetCurrentPropertyValue($ui::IsExpandCollapsePatternAvailableProperty) -or
                ($c.AutomationId -ceq $id -and $c.IsKeyboardFocusable)) {return $el}
        }
    }
}
function Write-SelectorDiagnostic {
    # Only public field names from this form, known IDs and control types go to CI.
    $names = @('From account','To account','Select account','Appearance','Language','Prepare a transfer')
    $ids = @('transfer-subject','transfer-recipient','theme','language')
    foreach ($window in (Vault-Windows)) {
        foreach ($el in $window.FindAll($scope::Descendants, $any)) {
            $c = $el.Current
            if ($c.Name -notin $names -and $c.AutomationId -notin $ids -and
                $c.ControlType -notin @([System.Windows.Automation.ControlType]::ComboBox,[System.Windows.Automation.ControlType]::List)) {continue}
            $label = if ($c.Name -in $names) {$c.Name} else {'<other>'}
            $id = if ($c.AutomationId -in $ids) {$c.AutomationId} else {'<other>'}
            Write-Host "Account selector: type=$($c.ControlType.ProgrammaticName) label=$label id=$id enabled=$($c.IsEnabled) focusable=$($c.IsKeyboardFocusable)"
        }
    }
}
function Select-VaultAccount($name,$option) {
    $ids = @{'From account'='transfer-subject';'To account'='transfer-recipient'}
    if (!$ids.ContainsKey($name)) {throw 'Unknown account selector'}
    $known = @(foreach ($item in $plan) {
        if ($item[0] -ceq 'expect' -and $item[1] -cmatch '^[0-9a-f]{96}$') {
            $address = [string]$item[1]
            if (($address.Substring(0,10) + [char]0x2026 + $address.Substring(88)) -ceq $option) {$address}
        }
    })
    if ($known.Count -ne 1) {throw 'Expected one verified fixture address for this option'}
    $address = $known[0]
    try {
        $box = Wait-For $name { Find-AccountSelector $name $ids[$name] }
        $expand = $null
        if ($box.TryGetCurrentPattern([System.Windows.Automation.ExpandCollapsePattern]::Pattern,[ref]$expand)) {
            try {
                $expand.Expand()
                $byName = [System.Windows.Automation.PropertyCondition]::new($ui::NameProperty,$option)
                $item = $box.FindFirst($scope::Descendants,$byName)
                $choice = $null
                if ($item -and $item.TryGetCurrentPattern([System.Windows.Automation.SelectionItemPattern]::Pattern,[ref]$choice)) {
                    $choice.Select()
                    Start-Sleep -Milliseconds 150
                }
            } catch [System.InvalidOperationException] { }
            # Some Chromium versions expose the popup outside the combo's UIA subtree.
            if ($expand.Current.ExpandCollapseState -eq [System.Windows.Automation.ExpandCollapseState]::Expanded) {$expand.Collapse()}
        }
        if (!(Find-Element $address $false)) {
            $box.SetFocus()
            $null = Wait-For "focused $name" {
                $focused = $ui::FocusedElement
                for ($depth=0; $focused -and $depth -lt 8; $depth++) {
                    if ([System.Windows.Automation.Automation]::Compare($focused,$box)) {return $true}
                    $focused = [System.Windows.Automation.TreeWalker]::RawViewWalker.GetParent($focused)
                }
            }
            [System.Windows.Forms.SendKeys]::SendWait('{HOME}' + $address.Substring(0,10))
        }
        # The shipped form renders this full address only after React accepts the selection.
        $null = Wait-For "selected address in $name" { Find-Element $address $false }
    } catch {
        Write-SelectorDiagnostic
        throw
    }
}
function Set-VaultField($name,$text,$password) {
    $null=Wait-For "writable $name" {
        $el=Find-Element $name $false $true
        if (!$el -or !$el.Current.IsEnabled) {return}
        if ($password -and !$el.Current.IsPassword) {throw "Unmasked password field"}
        # A newly re-enabled Chromium edit can expose ValuePattern before it accepts focus.
        # Route input to the exact edit. Never send a password to an unconfirmed foreground field.
        $set=$false
        try {
            $vp=$el.GetCurrentPattern([System.Windows.Automation.ValuePattern]::Pattern)
            if (!$vp.Current.IsReadOnly) { $vp.SetValue($text); $set=$true }
        } catch { }
        if ($set -and $name -ne 'Confirmation') {return $true}
        if ($set) {
            Start-Sleep -Milliseconds 100
            $save=Find-Element 'Approve and save' $true
            if ($save -and $save.Current.IsEnabled) {return $true}
        }
        try {
            if (!$el.Current.IsKeyboardFocusable) {return}
            $el.SetFocus()
            if (!$el.Current.HasKeyboardFocus) {return}
            [System.Windows.Forms.SendKeys]::SendWait('^a')
            [System.Windows.Forms.SendKeys]::SendWait($text)
            return $true
        } catch { return }
    }
}
function Find-Panel {
    if ($service.HasExited) {throw 'The bundled Rust process exited'}
    $processFilter = [System.Windows.Automation.PropertyCondition]::new($ui::ProcessIdProperty,[int]$servicePid)
    $dialogFilter = [System.Windows.Automation.PropertyCondition]::new($ui::ClassNameProperty,'#32770')
    foreach ($window in $ui::RootElement.FindAll($scope::Children,$processFilter)) {
        if ($window.Current.ClassName -eq '#32770') {return $window}
        $panel = $window.FindFirst($scope::Descendants,$dialogFilter)
        if ($panel -and $panel.Current.ProcessId -eq $servicePid) {return $panel}
    }
}
function Press($el) {
    $pattern=$null
    if($el.TryGetCurrentPattern([System.Windows.Automation.InvokePattern]::Pattern,[ref]$pattern)){ $pattern.Invoke() }
    elseif($el.TryGetCurrentPattern([System.Windows.Automation.TogglePattern]::Pattern,[ref]$pattern)){ $pattern.Toggle() }
    else { $el.GetCurrentPattern([System.Windows.Automation.SelectionItemPattern]::Pattern).Select() }
}
foreach ($step in $plan) {
    $action, $value = $step
    Write-Output ("Installed UI: " + $action)
    switch ($action) {
        'expect'   { $null = Wait-For $value {Find-Element $value $false} }
        'disabled' { $null = Wait-For "disabled $value" { $e = Find-Element $value $true; $e -and !$e.Current.IsEnabled } }
        'absent'   { if (Find-Element $value $true) {throw "Unexpected button $value"} }
        'type' { $fields=$value -split '\|',2; Set-VaultField $fields[0] $fields[1] $false }
        'secret' { Set-VaultField $value 'public-synthetic-demo-passphrase' $true }
        'wrong_secret' { Set-VaultField $value 'wrong-synthetic-password' $true }
        'choose' {
            $name, $option = $value -split '\|', 2
            Select-VaultAccount $name $option
        }
        'unlock_n1' {
            $dialog = Wait-For 'Vault N1 system password dialog' {
                if ($service.HasExited) {throw 'The bundled Rust process exited'}
                foreach ($p in (Get-CimInstance Win32_Process -Filter "ParentProcessId = $servicePid AND Name = 'powershell.exe'")) {
                    if (![string]::Equals($p.ExecutablePath,$expectedUnlock,[StringComparison]::OrdinalIgnoreCase)) {continue}
                    $cond = [System.Windows.Automation.PropertyCondition]::new($ui::ProcessIdProperty,[int]$p.ProcessId)
                    foreach ($window in $ui::RootElement.FindAll($scope::Children,$cond)) {
                        if ($window.Current.Name -ceq ('Aevotum ' + [char]0x00b7 + ' Authorize N1 payment')) {return $window}
                    }
                }
            }
            $children = $dialog.FindAll($scope::Descendants,$any)
            $key = $children | Where-Object { $_.Current.IsPassword -and $_.Current.ControlType -eq [System.Windows.Automation.ControlType]::Edit } | Select-Object -First 1
            $ok = $children | Where-Object { $_.Current.Name -ceq 'OK' -and $_.Current.ControlType -eq [System.Windows.Automation.ControlType]::Button } | Select-Object -First 1
            if (!$key -or !$ok) {throw 'System password field or confirmation unavailable'}
            [VaultDialog]::TypeFileName([IntPtr]$key.Current.NativeWindowHandle, 'public-synthetic-demo-passphrase')
            Press $ok
        }
        'click'    { Press (Wait-For $value { $e = Find-Element $value $true; if ($e -and $e.Current.IsEnabled) { $e } }) }
        default {
            $panel = Wait-For 'system file chooser' {Find-Panel}
            if ($action -eq 'cancel') {
                $buttonId = '2'
            } elseif ($action -in 'open','save','save_then_unlock') {
                $edit = Wait-For 'File name' {
                    foreach ($e in $panel.FindAll($scope::Descendants, $any)) {
                        if ($e.Current.ClassName -eq 'Edit' -and
                            ($e.Current.AutomationId -in '1148','1001' -or $e.Current.Name -match '^File name')) { return $e }
                    }
                }
                [VaultDialog]::TypeFileName([IntPtr]$edit.Current.NativeWindowHandle, $value)
                $buttonId = '1'
            } else {throw "Unknown action $action"}
            $response = Wait-For 'dialog response' {
                foreach ($e in $panel.FindAll($scope::Descendants, $any)) {
                    if ($e.Current.ClassName -eq 'Button' -and
                        $e.Current.AutomationId -eq $buttonId -and $e.Current.IsEnabled) { return $e }
                }
            }
            if (![VaultDialog]::PostMessage([IntPtr]$response.Current.NativeWindowHandle, 0x00f5, [UIntPtr]::Zero, [IntPtr]::Zero)) {
                throw 'Could not operate the native dialog button'
            }
            $null = Wait-For 'closed file chooser' { !(Find-Panel) }
            if ($action -eq 'save') {
                $null = Wait-For 'report at the selected destination' {Test-Path -LiteralPath $value -PathType Leaf}
            }
        }
    }
}

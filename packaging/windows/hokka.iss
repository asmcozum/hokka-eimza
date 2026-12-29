; SPDX-License-Identifier: GPL-3.0-or-later
; Yönetici izni istemeyen, kullanıcıya özel kurulum. Derleme: iscc /DSurum=0.1.0 packaging\windows\hokka.iss
#ifndef Surum
  #define Surum "0.0.0"
#endif

[Setup]
AppId={{6B0E4C0B-6C0D-4C57-9F0A-3C5D1C1B7E21}
AppName=Hokka e-İmza
AppVersion={#Surum}
AppVerName=Hokka e-İmza {#Surum}
AppPublisher=Hokka e-İmza (açık kaynak)
AppPublisherURL=https://github.com/asmcozum/hokka-eimza
AppSupportURL=https://github.com/asmcozum/hokka-eimza/issues
VersionInfoVersion={#Surum}
VersionInfoProductName=Hokka e-Imza
VersionInfoProductTextVersion={#Surum}
VersionInfoDescription=Hokka e-İmza kurulumu
DefaultDirName={localappdata}\Programs\Hokka
DisableProgramGroupPage=yes
DisableDirPage=yes
PrivilegesRequired=lowest
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
MinVersion=10.0
LicenseFile=..\..\LICENSE
SetupIconFile=hokka.ico
UninstallDisplayIcon={app}\hokka.exe
OutputDir=..\..\dist
OutputBaseFilename=hokka-{#Surum}-windows-x64-kurulum
Compression=lzma2
SolidCompression=yes
WizardStyle=modern
CloseApplications=force

[Languages]
Name: "tr"; MessagesFile: "compiler:Languages\Turkish.isl"
Name: "en"; MessagesFile: "compiler:Default.isl"

[CustomMessages]
tr.YasalBaslik=Yasal Uyarılar
en.YasalBaslik=Legal Notice
tr.YasalAciklama=Devam etmeden önce lütfen aşağıdaki uyarıları okuyun.
en.YasalAciklama=Please read the following notice before continuing.
tr.YasalYonerge=Kuruluma devam edebilmek için bu uyarıları kabul etmelisiniz.
en.YasalYonerge=You must accept this notice before continuing with the installation.
tr.YasalKabul=Uyarıları okudum ve &kabul ediyorum.
en.YasalKabul=I have read and &accept the notice.
tr.YasalRet=Uyarıları kabul &etmiyorum.
en.YasalRet=I &do not accept the notice.
tr.YasalDosya=yasal-uyarilar.txt
en.YasalDosya=legal-notice.txt

[Tasks]
Name: "baslangic"; Description: "Windows açılınca Hokka'yı başlat"

[Files]
Source: "yasal-uyarilar.txt"; Flags: dontcopy
Source: "legal-notice.txt"; Flags: dontcopy
Source: "..\..\target\release\hokka.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\..\LICENSE"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\..\LICENSE-EXCEPTION"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\..\SECURITY.md"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\..\NOTICE"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\..\dist\THIRD-PARTY-LICENSES.txt"; DestDir: "{app}"; Flags: ignoreversion

[Registry]
Root: HKCU; Subkey: "Software\Microsoft\Windows\CurrentVersion\Run"; ValueType: string; ValueName: "Hokka"; ValueData: """{app}\hokka.exe"""; Flags: uninsdeletevalue; Tasks: baslangic

[Icons]
Name: "{autoprograms}\Hokka e-İmza"; Filename: "{app}\hokka.exe"

[Run]
Filename: "{app}\hokka.exe"; Parameters: "--kur"; StatusMsg: "Yerel sertifika kuruluyor. Windows'un sorusuna Evet deyin..."; Flags: skipifsilent
Filename: "{app}\hokka.exe"; Description: "Hokka'yı şimdi başlat"; Flags: nowait postinstall skipifsilent

[UninstallRun]
Filename: "{sys}\taskkill.exe"; Parameters: "/f /im hokka.exe"; Flags: runhidden; RunOnceId: "Durdur"
Filename: "{app}\hokka.exe"; Parameters: "--kaldir"; RunOnceId: "Sertifika"

[UninstallDelete]
Type: filesandordirs; Name: "{localappdata}\Hokka\surucu"

[Code]
var
  Yasal: TOutputMsgMemoWizardPage;
  Kabul, Ret: TNewRadioButton;

procedure YasalSecildi(Sender: TObject);
begin
  WizardForm.NextButton.Enabled := Kabul.Checked;
end;

function Secenek(Ornek: TNewRadioButton; Metin: String): TNewRadioButton;
begin
  Result := TNewRadioButton.Create(Yasal);
  Result.Parent := Yasal.Surface;
  Result.SetBounds(Ornek.Left, Ornek.Top, Ornek.Width, Ornek.Height);
  Result.Anchors := Ornek.Anchors;
  Result.Caption := CustomMessage(Metin);
  Result.OnClick := @YasalSecildi;
end;

// Lisans sayfasıyla aynı düzende, onaylanmadan geçilemeyen ikinci sayfa.
procedure InitializeWizard;
begin
  Yasal := CreateOutputMsgMemoPage(wpLicense, CustomMessage('YasalBaslik'), CustomMessage('YasalAciklama'), CustomMessage('YasalYonerge'), '');
  ExtractTemporaryFile(CustomMessage('YasalDosya'));
  Yasal.RichEditViewer.Lines.LoadFromFile(ExpandConstant('{tmp}\') + CustomMessage('YasalDosya'));
  Yasal.RichEditViewer.Height := WizardForm.LicenseAcceptedRadio.Top - Yasal.RichEditViewer.Top - ScaleY(8);
  Kabul := Secenek(WizardForm.LicenseAcceptedRadio, 'YasalKabul');
  Ret := Secenek(WizardForm.LicenseNotAcceptedRadio, 'YasalRet');
  // Sessiz kurulumda lisans gibi kabul edilmiş sayılır.
  Kabul.Checked := WizardSilent;
  Ret.Checked := not WizardSilent;
end;

procedure CurPageChanged(CurPageID: Integer);
begin
  if CurPageID = Yasal.ID then
    YasalSecildi(nil);
end;

// Hokka belleğini başka programlara kapattığı için Windows onu kendiliğinden kapatamaz: dosyalar değişmeden önce burada durdurulur.
function PrepareToInstall(var NeedsRestart: Boolean): String;
var
  Code: Integer;
begin
  Exec(ExpandConstant('{sys}\taskkill.exe'), '/f /im hokka.exe', '', SW_HIDE, ewWaitUntilTerminated, Code);
  Result := '';
end;

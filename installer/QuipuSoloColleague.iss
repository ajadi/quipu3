#ifndef ColleagueVersion
#define ColleagueVersion "0.0.1.14"
#endif
#ifndef ColleaguePayload
#define ColleaguePayload "colleague-payload"
#endif
; The displayed product version may be SemVer (0.1.0-beta.1); the Windows
; file version must be four numeric parts, so it is passed separately.
#ifndef ColleagueFileVersion
#define ColleagueFileVersion ColleagueVersion
#endif

[Setup]
AppId=Quipu3.Solo.Colleague
AppName=Quipu3 Solo
AppVersion={#ColleagueVersion}
VersionInfoVersion={#ColleagueFileVersion}
VersionInfoProductTextVersion={#ColleagueVersion}
VersionInfoDescription=Quipu3 Solo Setup and Settings
; The owner-approved icon (assets/ICONS.md); Settings is a copy of Setup and
; shows the same icon, as does the Start menu shortcut that points at it.
SetupIconFile=..\assets\quipu3.ico
UninstallDisplayIcon={app}\Quipu Solo Settings.exe
PrivilegesRequired=lowest
SetupArchitecture=x64
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
DefaultDirName={localappdata}\Programs\Quipu3Solo
DefaultGroupName=Quipu3 Solo
UsePreviousAppDir=no
UsePreviousGroup=no
UsePreviousTasks=no
UsePreviousLanguage=no
UsePreviousPrivileges=no
DisableWelcomePage=yes
DisableDirPage=yes
DisableProgramGroupPage=yes
DisableReadyPage=no
DisableFinishedPage=no
Uninstallable=CreateRemover
CreateUninstallRegKey=SystemInstall
CloseApplications=no
RestartApplications=no
ChangesEnvironment=no
AlwaysRestart=no
SetupLogging=no
WizardStyle=modern
WizardSizePercent=115
OutputDir=out-colleague
OutputBaseFilename=Quipu3-windows-amd64-setup
Compression=lzma2
SolidCompression=yes

[Files]
Source: "{#ColleaguePayload}\quipu3.exe"; DestDir: "{app}"; Flags: ignoreversion; Check: CopyPayload
Source: "{#ColleaguePayload}\quipu-solo-integrity.exe"; DestDir: "{app}"; Flags: ignoreversion; Check: CopyPayload
Source: "{#ColleaguePayload}\quipu-solo-integrity.receipt.json"; DestDir: "{app}"; Flags: ignoreversion; Check: CopyPayload
Source: "{#ColleaguePayload}\inventory.json"; DestDir: "{app}"; Flags: ignoreversion; Check: CopyPayload
Source: "{#ColleaguePayload}\embed-artifacts.manifest.json"; DestDir: "{app}"; Flags: ignoreversion; Check: CopyPayload
Source: "{#ColleaguePayload}\WINDOWS-SOLO.md"; DestDir: "{app}"; Flags: ignoreversion; Check: CopyPayload
Source: "{#ColleaguePayload}\LICENSE"; DestDir: "{app}"; Flags: ignoreversion; Check: CopyPayload
Source: "{#ColleaguePayload}\LICENSE-NOTICE.md"; DestDir: "{app}"; Flags: ignoreversion; Check: CopyPayload
Source: "{#ColleaguePayload}\NOTICE.md"; DestDir: "{app}"; Flags: ignoreversion; Check: CopyPayload
Source: "{#ColleaguePayload}\LICENSES\*"; DestDir: "{app}\LICENSES"; Flags: ignoreversion; Check: CopyPayload
Source: "{#ColleaguePayload}\.local\models\gte-multilingual-base\onnx\model_int8.onnx"; DestDir: "{app}\.local\models\gte-multilingual-base\onnx"; Flags: ignoreversion; Check: CopyPayload
Source: "{#ColleaguePayload}\.local\models\gte-multilingual-base\tokenizer.json"; DestDir: "{app}\.local\models\gte-multilingual-base"; Flags: ignoreversion; Check: CopyPayload
Source: "{#ColleaguePayload}\.local\ort\onnxruntime-win-x64-1.20.1\lib\onnxruntime.dll"; DestDir: "{app}\.local\ort\onnxruntime-win-x64-1.20.1\lib"; Flags: ignoreversion; Check: CopyPayload
Source: "{srcexe}"; DestDir: "{app}"; DestName: "Quipu Solo Settings.exe"; Flags: external ignoreversion; Check: CopyPayload

[InstallDelete]
; Installed over 0.0.1.15..0.0.1.20: the earlier bundled E5 model is no longer
; loaded or shipped (TASK-160). Only these exact program files, its license
; text and the now-empty model folders are removed; the data folder is never
; touched.
Type: files; Name: "{app}\.local\models\multilingual-e5-small\onnx\model_O4.onnx"; Check: CopyPayload
Type: files; Name: "{app}\.local\models\multilingual-e5-small\onnx\tokenizer.json"; Check: CopyPayload
Type: dirifempty; Name: "{app}\.local\models\multilingual-e5-small\onnx"; Check: CopyPayload
Type: dirifempty; Name: "{app}\.local\models\multilingual-e5-small"; Check: CopyPayload
Type: files; Name: "{app}\LICENSES\multilingual-e5-small-LICENSE.txt"; Check: CopyPayload
; The Start menu folder is "Quipu3 Solo" since 0.1.0-beta.1; remove the earlier
; "Quipu Solo" shortcut so only one Settings entry remains.
Type: files; Name: "{userprograms}\Quipu Solo\Settings.lnk"; Check: SystemInstall
Type: dirifempty; Name: "{userprograms}\Quipu Solo"; Check: SystemInstall

[Icons]
Name: "{userprograms}\Quipu3 Solo\Settings"; Filename: "{app}\Quipu Solo Settings.exe"; Parameters: "/SETTINGS"; Check: SystemInstall

[Code]
const
 CRLF = #13#10;
 Marker = 'Quipu Solo installation.ini';
var
 ModePage, ConfigPage: TWizardPage;
 LocalMode, SharedMode: TNewRadioButton;
 ProgramDir, DataDir, BindAddress, PeerAddress, PortEdit: TNewEdit;
 SignIn, ModeClaude, ModeCodex, ConfigClaude, ConfigCodex: TNewCheckBox;
 ModeClientsLabel, ConfigClientsLabel: TNewStaticText;
 ConfigButton, EditButton, AccessButton, FinishAccess, FinishClaude, FinishCodex: TNewButton;
 FinishText: TNewMemo;
 Cli, ProgramPath, DataPath, BoundData, ActiveConfig, ProjectPath, LiveMode: String;
 Detail, Fixture, Receipt, StatusText: String;
 ClaudeStatus, CodexStatus, ClaudeDetail, CodexDetail: String;
 Configuring, Confirmed, IsSettings, ReadOnly, Configured: Boolean;
 Serial: Integer;

function HasFlag(const S: String): Boolean;
var I: Integer;
begin
 Result := True;
 for I := 1 to ParamCount do if CompareText(ParamStr(I), '/'+S)=0 then exit;
 Result := False;
end;

function SettingsMode: Boolean;
begin
 Result := HasFlag('SETTINGS') or (CompareText(ExtractFileName(ExpandConstant('{srcexe}')), 'Quipu Solo Settings.exe')=0);
end;

function CopyPayload: Boolean;
begin Result := not SettingsMode; end;

function SystemInstall: Boolean;
begin Result := CopyPayload and (ExpandConstant('{param:FIXTUREROOT|}')=''); end;

function CreateRemover: Boolean;
begin
 Result := SystemInstall or (CopyPayload and HasFlag('FIXTUREUNINSTALL') and (ExpandConstant('{param:FIXTUREROOT|}')<>''));
end;

function CleanArg(const S: String): Boolean;
var I: Integer;
begin
 Result := False;
 for I := 1 to Length(S) do if (Ord(S[I])<32) or (S[I]='"') then exit;
 Result := True;
end;

function Quoted(const S: String): String;
var I: Integer;
begin
 if not CleanArg(S) then RaiseException('Enter a value without quotation marks or control characters.');
 Result := '"'+S;
 I := Length(S);
 while (I>0) and (S[I]='\') do begin Result := Result+'\'; I := I-1; end;
 Result := Result+'"';
end;

function ChildOf(const P, Root: String): Boolean;
begin Result := Pos(Uppercase(AddBackslash(Root)), Uppercase(AddBackslash(P)))=1; end;

function FullDir(const S: String): Boolean;
begin
 Result := False;
 if (Length(S)<4) or not CleanArg(S) then exit;
 if (Copy(S,2,2)<>':\') or (CompareText(RemoveBackslashUnlessRoot(ExpandFileName(S)), RemoveBackslashUnlessRoot(S))<>0) then exit;
 Result := True;
end;

function NextScratch(const Ext: String): String;
begin
 Serial := Serial+1;
 Result := ExpandConstant('{tmp}')+'\quipu-result-'+IntToStr(Serial)+Ext;
end;

function RunCLI(const Args: String): Boolean;
var Code: Integer; Output: TExecOutput; Reason: String;
begin
 Result := False; Code := -1;
 if not FileExists(Cli) then begin Detail := 'The packaged Quipu3 executable is missing.'; exit; end;
 try
  Result := ExecAndCaptureOutput(Cli,Args,ExtractFileDir(Cli),SW_HIDE,ewWaitUntilTerminated,Code,Output) and (Code=0) and not Output.Error;
 except
  Result := False;
 end;
 if Result then exit;
 Detail := 'Quipu3 could not complete this operation. Check the selected folders and settings.';
 if GetArrayLength(Output.StdErr)=0 then exit;
 Reason := Lowercase(Output.StdErr[0]);
 if (Pos('not privately owned',Reason)>0) or (Pos('not protected',Reason)>0) then
  Detail := 'Choose a data folder in a location private to this Windows account, such as your user profile.'
 else if (Pos('another installation',Reason)>0) or (Pos('binding differs',Reason)>0) then
  Detail := 'The selected data folder belongs to another installation. Choose a new empty folder or the original Quipu3 data folder.'
 else if Pos('concrete peer',Reason)>0 then
  Detail := 'Enter a numeric listen address and a concrete LAN or VPN address for other devices.'
 else if Pos('device label must',Reason)>0 then
  Detail := 'Use a device label of 1 to 64 characters without control or formatting characters.'
 else if (Pos('already owned by a local core',Reason)>0) or (Pos('already owned or opening',Reason)>0) then
  Detail := 'Close local Claude or Codex sessions using this memory, then try again.'
 else if Pos('in progress',Reason)>0 then Detail := 'Another Quipu3 settings operation is in progress. Wait for it to finish, then try again.';
end;

function IniValue(const FileName, Section, Key, Fallback: String): String;
var Lines: TArrayOfString; I, P: Integer; Here, Line: String;
begin
 Result := Fallback; Here := '';
 if not LoadStringsFromFile(FileName, Lines) then exit;
 for I := 0 to GetArrayLength(Lines)-1 do begin
  Line := Lines[I];
  if Copy(Line,1,1)='[' then Here := Line
  else if CompareText(Here, '['+Section+']')=0 then begin
   P := Pos('=', Line);
   if (P>0) and (CompareText(Copy(Line,1,P-1),Key)=0) then begin Result := Copy(Line,P+1,Length(Line)); exit; end;
  end;
 end;
end;

function ValOf(const K: String): String;
begin Result := IniValue(Receipt,'result',K,''); end;

function RunResult(const Args: String): Boolean;
var Ok: Boolean; Why: String;
begin
 Receipt := NextScratch('.ini');
 Ok := RunCLI(Args+' --result '+Quoted(Receipt));
 Result := Ok and FileExists(Receipt);
 if not Result then begin
  Why := ValOf('status'); if (Why<>'') and (Why<>'error') and CleanArg(Why) then Detail := Detail+' ('+Why+')';
 end;
end;

function ModeName: String;
begin if SharedMode.Checked then Result := 'shared' else Result := 'local'; end;

function SettingsArgs(const Action: String; IncludeChoices: Boolean): String;
begin
 Result := 'settings '+Action+' --data-dir '+Quoted(DataDir.Text);
 if not IncludeChoices then exit;
 Result := Result+' --mode '+ModeName;
 if SharedMode.Checked then begin
  Result := Result+' --listen '+Quoted(BindAddress.Text)+' --peer '+Quoted(PeerAddress.Text)+' --port '+Quoted(PortEdit.Text);
  if SignIn.Checked then Result := Result+' --autostart=true' else Result := Result+' --autostart=false';
 end;
end;

function SettingsCall(const Action: String; Choices: Boolean): Boolean;
begin
 Result := RunResult(SettingsArgs(Action, Choices)) and (ValOf('code')='ok');
 if not Result and (Detail='') then Detail := 'Quipu3 could not verify the settings.';
end;

function NewLabel(const Caption: String; Parent: TWizardPage; X, Y, W: Integer): TNewStaticText;
begin
 Result := TNewStaticText.Create(WizardForm); Result.Parent := Parent.Surface; Result.AutoSize := False;
 Result.WordWrap := True; Result.Caption := Caption; Result.SetBounds(ScaleX(X), ScaleY(Y), ScaleX(W), ScaleY(29));
end;

function NewButton(Parent: TWinControl; const Caption: String; X,Y,W: Integer; Action: TNotifyEvent): TNewButton;
begin
 Result := TNewButton.Create(WizardForm); Result.Parent := Parent; Result.Caption := Caption;
 Result.SetBounds(ScaleX(X),ScaleY(Y),ScaleX(W),ScaleY(24)); Result.OnClick := Action;
end;

function NewEdit(Parent: TWizardPage; const Caption, Value: String; X,Y,W: Integer): TNewEdit;
begin
 if Y=93 then NewLabel(Caption,Parent,X,Y,W).Tag := 20 else NewLabel(Caption,Parent,X,Y,W);
 Result := TNewEdit.Create(WizardForm); Result.Parent := Parent.Surface; Result.Text := Value;
 Result.SetBounds(ScaleX(X),ScaleY(Y+16),ScaleX(W),ScaleY(21));
end;

function NewMode(const Title, Explanation: String; Y: Integer): TNewRadioButton;
begin
 Result := TNewRadioButton.Create(WizardForm); Result.Parent := ModePage.Surface; Result.Caption := Title;
 Result.Font.Style := [fsBold]; Result.SetBounds(ScaleX(3),ScaleY(Y),ScaleX(430),ScaleY(22));
 NewLabel(Explanation, ModePage, 22, Y+25, 414);
end;

procedure ClientChoiceChanged(Sender: TObject);
var Box, Other: TNewCheckBox;
begin
 Box := TNewCheckBox(Sender);
 if Box=ModeClaude then Other := ConfigClaude
 else if Box=ModeCodex then Other := ConfigCodex
 else if Box=ConfigClaude then Other := ModeClaude
 else Other := ModeCodex;
 if Other.Checked<>Box.Checked then Other.Checked := Box.Checked;
end;

function ClientChoice(Page: TWizardPage; const Title: String; X,Y: Integer; Selected: Boolean): TNewCheckBox;
begin
 Result := TNewCheckBox.Create(WizardForm); Result.Parent := Page.Surface;
 Result.SetBounds(ScaleX(X),ScaleY(Y),ScaleX(193),ScaleY(22));
 Result.Caption := Title; Result.Checked := Selected; Result.Enabled := not ReadOnly;
 Result.OnClick := @ClientChoiceChanged;
end;

procedure BrowseDir(Sender: TObject);
var E: TNewEdit; Path: String;
begin
 if TNewButton(Sender).Tag=1 then E := ProgramDir else E := DataDir;
 Path := E.Text;
 if BrowseForFolder('Select a local folder', Path, True) then E.Text := Path;
end;

procedure UpdateControls;
var Enabled: Boolean; I: Integer;
begin
 Enabled := SharedMode.Checked;
 for I := 0 to ConfigPage.Surface.ControlCount-1 do
  if ConfigPage.Surface.Controls[I].Tag=20 then ConfigPage.Surface.Controls[I].Visible := Enabled;
 BindAddress.Visible := Enabled; PeerAddress.Visible := Enabled; PortEdit.Visible := Enabled; SignIn.Visible := Enabled;
 ModeClaude.Visible := not Enabled; ModeCodex.Visible := not Enabled; ModeClientsLabel.Visible := not Enabled;
 ConfigClaude.Visible := not Enabled; ConfigCodex.Visible := not Enabled; ConfigClientsLabel.Visible := not Enabled;
 AccessButton.Enabled := IsSettings and Configured and not ReadOnly and (LiveMode=ModeName);
 if Enabled then AccessButton.Top := ScaleY(203) else AccessButton.Top := ScaleY(164);
end;

procedure ModeChanged(Sender: TObject);
begin
 UpdateControls;
 if WizardForm.CurPageID=ModePage.ID then begin
  if SharedMode.Checked then WizardForm.NextButton.Caption := 'Next' else WizardForm.NextButton.Caption := 'Review';
 end;
end;

procedure ConfigureClick(Sender: TObject);
begin Configuring := True; WizardForm.NextButton.OnClick(WizardForm.NextButton); end;

procedure ChangeClick(Sender: TObject);
begin Configuring := True; WizardForm.BackButton.OnClick(WizardForm.BackButton); end;

function TextDialog(const Title, Text, Action: String): Boolean;
var Form: TSetupForm; Memo: TNewMemo; Done, Proceed: TNewButton;
begin
 Form := CreateCustomForm(500, 310, False, True);
 try
  Form.Caption := Title; Form.ClientWidth := ScaleX(500); Form.ClientHeight := ScaleY(310);
  Memo := TNewMemo.Create(Form); Memo.Parent := Form; Memo.ReadOnly := True;
  Memo.SetBounds(ScaleX(12),ScaleY(12),ScaleX(476),ScaleY(245));
  Memo.ScrollBars := ssBoth; Memo.WordWrap := False; Memo.Text := Text;
  Done := NewButton(Form,'Close',404,269,84,nil); Done.ModalResult := mrOK; Done.Cancel := True;
  if Action<>'' then begin
   Proceed := NewButton(Form,Action,235,269,162,nil); Proceed.ModalResult := mrYes;
  end;
  Result := Form.ShowModal=mrYes;
 finally Form.Free; end;
end;

function ClientName(const Kind: String): String;
begin
 if Kind='codex' then Result := 'Codex' else Result := 'Claude Code';
end;

function FixtureFolder(const Name: String): Boolean;
var Path: String;
begin
 Path := GetEnv(Name);
 Result := FullDir(Path) and ChildOf(Path,Fixture);
end;

function CanChangeClients: Boolean;
begin
 Result := not ReadOnly;
 if not Result then exit;
 if Fixture='' then exit;
 Result := FixtureFolder('USERPROFILE') and FixtureFolder('HOME') and FixtureFolder('LOCALAPPDATA') and
  FixtureFolder('APPDATA') and FixtureFolder('TEMP') and FixtureFolder('TMP') and
  FixtureFolder('CODEX_HOME') and FixtureFolder('CLAUDE_CONFIG_DIR');
end;

procedure RecordClient(const Kind, State, Message: String);
begin
 if Kind='codex' then begin CodexStatus := State; CodexDetail := Message; end
 else begin ClaudeStatus := State; ClaudeDetail := Message; end;
end;

function ClientReport(const Kind, State, Message: String): String;
begin
 Result := ClientName(Kind)+': '+State;
 if Message<>'' then Result := Result+' — '+Message;
end;

function ClientSummary: String;
begin
 Result := ClientReport('claude',ClaudeStatus,ClaudeDetail)+CRLF+ClientReport('codex',CodexStatus,CodexDetail);
end;

procedure UpdateFinishText;
var Summary: String;
begin
 if Confirmed then begin
  WizardForm.FinishedHeadingLabel.Caption := 'Quipu3 Solo settings applied';
  if ReadOnly then WizardForm.FinishedHeadingLabel.Caption := 'Quipu3 Solo settings checked';
  Summary := StatusText+CRLF+'Data folder: '+DataPath+CRLF+CRLF+ClientSummary+CRLF+CRLF;
  if SharedMode.Checked then Summary := Summary+'Use Device access to enroll or import one connection per app. ';
  Summary := Summary+'After connecting, open a new client session to try Quipu3. Return here from Start > Quipu3 Solo > Settings.';
 end else begin
  WizardForm.FinishedHeadingLabel.Caption := 'Quipu3 Solo needs attention';
  Summary := Detail+CRLF+CRLF+ClientSummary+CRLF+CRLF+'Open Settings or run Setup again after resolving the issue.';
 end;
 FinishText.Text := Summary;
end;

procedure RegisterClient(const Kind, Connection: String);
var Args, State, Message: String; Ok: Boolean;
begin
 if not CanChangeClients then begin
  RecordClient(Kind,'error','Setup cannot change clients in this profile.'); exit;
 end;
 Args := 'agent-setup --client '+Kind;
 if Connection<>'' then Args := Args+' --connection '+Quoted(Connection)
 else Args := Args+' --data-dir '+Quoted(DataPath);
 Detail := '';
 Ok := RunResult(Args);
 State := ValOf('status'); Message := ValOf('detail');
 if State='not-found' then State := 'not found';
 if ((State<>'connected') and (State<>'prepared') and (State<>'skipped') and (State<>'not found') and (State<>'error')) or
      (((State='connected') or (State='prepared')) and not Ok) then begin
  State := 'error'; Message := 'Setup could not verify the registration result.';
 end;
 RecordClient(Kind,State,Message);
end;

procedure OfferRegistration(const Kind, Connection: String);
var Target, State, Message: String;
begin
 if Connection='' then Target := 'local memory' else Target := 'the imported device connection';
 if MsgBox('Connect '+ClientName(Kind)+' to '+Target+' and install the Solo instructions for all projects in your Windows account?',
   mbConfirmation,MB_YESNO or MB_DEFBUTTON2)<>IDYES then exit;
 RegisterClient(Kind,Connection);
 if Kind='codex' then begin State := CodexStatus; Message := CodexDetail; end
 else begin State := ClaudeStatus; Message := ClaudeDetail; end;
 UpdateFinishText;
 MsgBox(ClientReport(Kind,State,Message),mbInformation,MB_OK);
end;

procedure ImportClient(const Kind, FileName: String);
var Connection: String;
begin
 if not CanChangeClients then begin MsgBox('Setup cannot import access in this profile.',mbError,MB_OK); exit; end;
 if not RunResult('connect import --client '+Kind+' --access-file '+Quoted(FileName)) then begin
  RecordClient(Kind,'error','Could not import the access file.'); UpdateFinishText;
  MsgBox(Detail+CRLF+'For a transferred file, run quipu3 connect inbox and copy it into the private folder it reports.',mbError,MB_OK); exit;
 end;
 Connection := ValOf('connection');
 if (ValOf('status')<>'prepared') or not FullDir(Connection) or not FileExists(Connection) or
    ((Fixture<>'') and not ChildOf(Connection,Fixture)) then begin
  RecordClient(Kind,'error','Could not verify the imported connection file.'); UpdateFinishText;
  MsgBox('Could not verify the imported connection file.',mbError,MB_OK); exit;
 end;
 RecordClient(Kind,'prepared','Access imported. Registration has not been requested.');
 UpdateFinishText;
 OfferRegistration(Kind,Connection);
end;

function GrantID(const S: String): Boolean;
var I: Integer;
begin
 Result := False; if Length(S)<>36 then exit;
 for I := 1 to 36 do begin
  if (I=9) or (I=14) or (I=19) or (I=24) then begin if S[I]<>'-' then exit; end
  else if Pos(Lowercase(S[I]),'0123456789abcdef')=0 then exit;
 end;
 Result := True;
end;

procedure AccessClick(Sender: TObject);
var Form: TSetupForm; Label1, Summary: TNewStaticText; List, Kind: TNewComboBox; Name: TNewEdit;
 Enroll, Revoke, ImportBtn, ReuseBtn, Done: TNewButton; Ids: TStringList;
 I,Count,Choice: Integer; KindName,Key,ID,FileName,DeviceLabel,Shown,Note: String; HostReady: Boolean;
begin
 if ReadOnly or not FileExists(Cli) or (CompareText(Cli,AddBackslash(ProgramPath)+'quipu3.exe')<>0) then exit;
 if not CanChangeClients then begin MsgBox('Use a profile inside the selected test root.',mbError,MB_OK); exit; end;
 Form := CreateCustomForm(500, 310, False, True); Ids := TStringList.Create;
 try
  Form.Caption := 'Device access'; Form.ClientWidth := ScaleX(485); Form.ClientHeight := ScaleY(310);
  Label1 := TNewStaticText.Create(Form); Label1.Parent := Form; Label1.WordWrap := True; Label1.AutoSize := False;
  Label1.SetBounds(ScaleX(12),ScaleY(12),ScaleX(460),ScaleY(39));
  Label1.Caption := 'Enter any device label, such as Work laptop, and choose an app. Each enrollment creates a private access file for one connection.';
  Name := TNewEdit.Create(Form); Name.Parent := Form; Name.Text := 'My computer'; Name.SetBounds(ScaleX(12),ScaleY(55),ScaleX(225),ScaleY(23));
  Kind := TNewComboBox.Create(Form); Kind.Parent := Form; Kind.Style := csDropDownList;
  Kind.Items.Add('Claude Code'); Kind.Items.Add('Codex'); Kind.ItemIndex := 0;
  Kind.SetBounds(ScaleX(244),ScaleY(55),ScaleX(220),ScaleY(24));
  Enroll := NewButton(Form,'Enroll a device',12,89,142,nil); Enroll.ModalResult := 101;
  Summary := TNewStaticText.Create(Form); Summary.Parent := Form; Summary.Caption := 'Active devices'; Summary.AutoSize := True;
  Summary.SetBounds(ScaleX(12),ScaleY(136),ScaleX(110),ScaleY(18));
  List := TNewComboBox.Create(Form); List.Parent := Form; List.Style := csDropDownList;
  List.SetBounds(ScaleX(12),ScaleY(158),ScaleX(310),ScaleY(24));
  Revoke := NewButton(Form,'Revoke access',329,156,135,nil); Revoke.ModalResult := 102;
  ImportBtn := NewButton(Form,'Import an access file…',12,213,205,nil); ImportBtn.ModalResult := 103;
  ReuseBtn := NewButton(Form,'Use an imported connection…',226,213,239,nil); ReuseBtn.ModalResult := 104;
  Done := NewButton(Form,'Close',380,265,85,nil); Done.ModalResult := mrOK; Done.Cancel := True;
  repeat
   HostReady := Configured and (LiveMode='shared') and (ActiveConfig<>'');
   Enroll.Enabled := HostReady; List.Items.Clear; Ids.Clear; Revoke.Enabled := False;
   if HostReady then begin
    if RunResult('device list --data-dir '+Quoted(DataDir.Text)) then begin
     Count := StrToIntDef(ValOf('count'), -1);
     if Count<0 then Summary.Caption := 'Could not read the device list.'
     else if ValOf('labels')='unavailable' then Summary.Caption := 'Active devices (labels unreadable)'
     else Summary.Caption := 'Active devices';
     for I := 1 to Count do begin
      Key := 'device'+IntToStr(I); ID := IniValue(Receipt,Key,'id','');
      if GrantID(ID) then begin
       Shown := IniValue(Receipt,Key,'label',''); if Shown='' then Shown := IniValue(Receipt,Key,'name','');
       Ids.Add(ID); List.Items.Add(Shown+' — '+IniValue(Receipt,Key,'kind','')+' ('+Copy(ID,1,8)+')');
      end;
     end;
     if List.Items.Count>0 then begin List.ItemIndex := 0; Revoke.Enabled := True; end;
    end else Summary.Caption := 'The device list is unavailable.';
   end else Summary.Caption := 'Apply shared mode to enroll or revoke access.';
   Choice := Form.ShowModal;
   if Kind.ItemIndex=1 then KindName := 'codex' else KindName := 'claude';
   case Choice of
    101: begin
     DeviceLabel := Trim(Name.Text);
     if DeviceLabel='' then MsgBox('Enter a device label.',mbError,MB_OK)
     else if not CleanArg(DeviceLabel) then MsgBox('A device label cannot contain double quotation marks (") or control characters.',mbError,MB_OK)
     else if RunResult('device enroll --data-dir '+Quoted(DataDir.Text)+' --label '+Quoted(DeviceLabel)+' --client-kind '+KindName) then begin
      FileName := ValOf('access_file'); Note := '';
      if ValOf('label_status')='not_saved' then
       Note := CRLF+CRLF+'The device label was not saved. The access file works; set the label later with quipu3 device label.';
      if (FileName='') or not FileExists(FileName) then MsgBox('The private access file could not be verified. Check the device list before enrolling again.',mbError,MB_OK)
      else if TextDialog('Device enrolled','Private access file'+CRLF+FileName+CRLF+CRLF+
       'Transfer this file privately to the other computer and select the same app during import. For a connection here, choose Use on this PC.'+Note,
       'Use on this PC') then ImportClient(KindName,FileName);
     end else MsgBox(Detail,mbError,MB_OK);
    end;
    102: if (List.ItemIndex>=0) and (List.ItemIndex<Ids.Count) then
     if MsgBox('Revoke access for '+List.Items[List.ItemIndex]+'?',mbConfirmation,MB_YESNO or MB_DEFBUTTON2)=IDYES then
      if not RunResult('device revoke --data-dir '+Quoted(DataDir.Text)+' --grant-id '+Quoted(Ids[List.ItemIndex])) then MsgBox(Detail,mbError,MB_OK);
    103: begin
     FileName := '';
     if GetOpenFileName('Select a private Quipu3 device access file',FileName,GetEnv('USERPROFILE'),'Access files (*.json)|*.json|All files|*.*','json') then
      ImportClient(KindName,FileName);
    end;
    104: begin
     FileName := '';
     if GetOpenFileName('Select an imported connection for '+ClientName(KindName),FileName,
        AddBackslash(GetEnv('USERPROFILE'))+'.quipu3\connections','Connection files (*.json)|*.json','json') then begin
      if (Fixture<>'') and not ChildOf(FileName,Fixture) then MsgBox('Use a connection inside the selected test root.',mbError,MB_OK)
      else OfferRegistration(KindName,FileName);
     end;
    end;
   end;
  until (Choice<101) or (Choice>104);
 finally Ids.Free; Form.Free; end;
end;

procedure ClientClick(Sender: TObject);
begin
 if not Confirmed or ReadOnly or (LiveMode<>'local') then exit;
 if Sender=FinishCodex then OfferRegistration('codex','') else OfferRegistration('claude','');
end;

function NonemptyDir(const Path: String): Boolean;
var Find: TFindRec;
begin
 Result := False;
 if FindFirst(AddBackslash(Path)+'*',Find) then try
  repeat
   if (Find.Name<>'.') and (Find.Name<>'..') then begin Result := True; exit; end;
  until not FindNext(Find);
 finally FindClose(Find); end;
end;

function InstallerFile: String;
begin Result := AddBackslash(ProgramDir.Text)+Marker; end;

function CheckPaths: String;
var Old: String;
begin
 Result := '';
 ProgramPath := RemoveBackslashUnlessRoot(Trim(ProgramDir.Text)); DataPath := RemoveBackslashUnlessRoot(Trim(DataDir.Text));
 if not FullDir(ProgramPath) or not FullDir(DataPath) or (CompareText(ProgramPath,DataPath)=0) or ChildOf(ProgramPath,DataPath) or ChildOf(DataPath,ProgramPath) then begin
  Result := 'Choose two separate, absolute local folders for Quipu3 and its data.'; exit;
 end;
 if (Fixture<>'') and (not ChildOf(ProgramPath,Fixture) or not ChildOf(DataPath,Fixture) or (CompareText(ProgramPath,Fixture)=0) or (CompareText(DataPath,Fixture)=0)) then begin
  Result := 'Fixture program and data folders must both be inside the specified test root.'; exit;
 end;
 if FileExists(InstallerFile) then begin
  Old := IniValue(InstallerFile,'install','data','');
  if (IniValue(InstallerFile,'install','format','')<>'quipu-solo-install/v1') or (CompareText(Old,DataPath)<>0) then
   Result := 'This installation already uses another data folder. Run Setup with a new program folder to make a separate installation.';
 end else if IsSettings then Result := 'The saved Quipu3 installation record is missing.'
 else if NonemptyDir(ProgramPath) then Result := 'The selected program folder already contains files. Choose an empty program folder for this installation.';
end;

procedure CaptureSettings;
begin
 Configured := ValOf('status')='configured'; LiveMode := ValOf('mode'); ActiveConfig := ValOf('config'); ProjectPath := ValOf('project');
end;

procedure LoadExisting;
begin
 BoundData := '';
 if not FileExists(InstallerFile) then exit;
 if IniValue(InstallerFile,'install','format','')<>'quipu-solo-install/v1' then exit;
 BoundData := IniValue(InstallerFile,'install','data','');
 if not FullDir(BoundData) then RaiseException('The saved Quipu3 data folder is invalid.');
 if (ExpandConstant('{param:DATA|}')<>'') and (CompareText(ExpandConstant('{param:DATA|}'),BoundData)<>0) then
  RaiseException('This program is bound to another data folder. To create a separate installation, choose a new program and data folder in Setup.');
 if (Fixture<>'') and not ChildOf(BoundData,Fixture) then RaiseException('The installation is outside this test root.');
 DataDir.Text := BoundData;
 if not SettingsCall('show',False) then RaiseException(Detail);
 CaptureSettings;
 if not Configured then begin
  if (ValOf('status')='fresh') or (ValOf('status')='interrupted') then exit;
  RaiseException('The configured Quipu3 data folder could not be verified.');
 end;
 SharedMode.Checked := LiveMode='shared'; LocalMode.Checked := not SharedMode.Checked;
 if SharedMode.Checked then begin
  BindAddress.Text := ValOf('listen'); PeerAddress.Text := ValOf('peer'); PortEdit.Text := ValOf('port'); SignIn.Checked := ValOf('autostart')='true';
 end;
end;

procedure InitializeWizard;
var FolderBrowse, DataBrowse: TNewButton; DefaultData, Choice: String;
begin
 IsSettings := SettingsMode; ReadOnly := HasFlag('READONLYCHECK'); Fixture := ExpandConstant('{param:FIXTUREROOT|}');
 if (Fixture<>'') and (not FullDir(Fixture) or not DirExists(Fixture)) then RaiseException('Choose an existing absolute test root.');
 if ReadOnly and not IsSettings then RaiseException('Read-only settings check requires an installed Settings wizard.');
 if ReadOnly and (HasFlag('CONNECTCLAUDE') or HasFlag('CONNECTCODEX')) then RaiseException('Read-only Settings cannot register clients.');
 RecordClient('claude','skipped','No change requested in this run.');
 RecordClient('codex','skipped','No change requested in this run.');
 if IsSettings then begin
  WizardForm.Caption := 'Quipu3 Solo Settings';
  ProgramPath := ExtractFileDir(ExpandConstant('{srcexe}')); Cli := AddBackslash(ProgramPath)+'quipu3.exe';
 end else begin
  ProgramPath := WizardDirValue; ExtractTemporaryFile('quipu3.exe'); Cli := ExpandConstant('{tmp}\quipu3.exe');
 end;
 if (Fixture<>'') and not ChildOf(ProgramPath,Fixture) then RaiseException('Choose a program folder inside the test root.');
 WizardForm.DirEdit.Text := ProgramPath;
 if not FileExists(Cli) or (Lowercase(GetSHA256OfFile(Cli))<>'{#GetSHA256OfFile(ColleaguePayload + "/quipu3.exe")}') then RaiseException('The Quipu3 executable does not match this Setup. Run the original Setup to repair it.');
 DefaultData := ExpandConstant('{param:DATA|}'); if DefaultData='' then DefaultData := AddBackslash(GetEnv('USERPROFILE'))+'Quipu3Data';

 ModePage := CreateCustomPage(wpWelcome,'How will you use Quipu3 Solo?','Choose where your memory lives. You can change modes later in Settings.');
 LocalMode := NewMode('This computer only','Keep memory on this PC. Apps use a local connection.',0); LocalMode.Checked := True;
 SharedMode := NewMode('Share memory across my computers','Keep one memory on this PC and connect your other devices over HTTPS.',58);
 ModeClaude := ClientChoice(ModePage,'Connect Claude Code',0,120,HasFlag('CONNECTCLAUDE'));
 ModeCodex := ClientChoice(ModePage,'Connect Codex',198,120,HasFlag('CONNECTCODEX'));
 ModeClientsLabel := NewLabel('For all projects in your Windows account. Includes Solo instructions.',ModePage,0,145,430);
 ConfigButton := NewButton(ModePage.Surface,'Configure…',0,186,110,@ConfigureClick);
 NewLabel('Choose folders, network settings and device access.',ModePage,121,191,312);
 ConfigPage := CreateCustomPage(ModePage.ID,'Configure Quipu3 Solo','Choose the folders and connection settings for this computer.');
 ProgramDir := NewEdit(ConfigPage,'Program folder',ProgramPath,0,0,343);
 FolderBrowse := NewButton(ConfigPage.Surface,'Browse…',350,14,79,@BrowseDir); FolderBrowse.Tag := 1;
 DataDir := NewEdit(ConfigPage,'Data folder',DefaultData,0,42,343);
 DataBrowse := NewButton(ConfigPage.Surface,'Browse…',350,56,79,@BrowseDir); DataBrowse.Tag := 2;
 BindAddress := NewEdit(ConfigPage,'Listen address','0.0.0.0',0,93,145);
 PeerAddress := NewEdit(ConfigPage,'Address your other devices use','',154,93,185);
 PortEdit := NewEdit(ConfigPage,'TCP port','8765',348,93,79);
 NewLabel('Use a reachable LAN or VPN address. 127.0.0.1 works only on this PC.',ConfigPage,0,136,430).Tag := 20;
 SignIn := TNewCheckBox.Create(WizardForm); SignIn.Parent := ConfigPage.Surface;
 SignIn.SetBounds(0,ScaleY(169),ScaleX(400),ScaleY(22)); SignIn.Caption := 'Start sharing when I sign in'; SignIn.Checked := False;
 AccessButton := NewButton(ConfigPage.Surface,'Manage device access…',0,203,167,@AccessClick);
 ConfigClaude := ClientChoice(ConfigPage,'Connect Claude Code',0,98,ModeClaude.Checked);
 ConfigCodex := ClientChoice(ConfigPage,'Connect Codex',198,98,ModeCodex.Checked);
 ConfigClientsLabel := NewLabel('For all projects in your Windows account. Includes Solo instructions.',ConfigPage,0,123,430);
 LoadExisting;
 if IsSettings then begin
  if BoundData='' then RaiseException('Settings could not identify the program and data folders for this installation.');
  ProgramDir.ReadOnly := True; DataDir.ReadOnly := True; FolderBrowse.Enabled := False; DataBrowse.Enabled := False;
  ConfigPage.Description := 'This installation uses the folders below. For separate folders, run Setup and choose a new program location.';
 end;
 Choice := Lowercase(ExpandConstant('{param:MODE|}'));
 if Choice<>'' then begin
  if (Choice<>'shared') and (Choice<>'local') then RaiseException('Unknown Quipu3 mode.');
  SharedMode.Checked := Choice='shared'; LocalMode.Checked := not SharedMode.Checked;
 end;
 Choice := ExpandConstant('{param:LISTEN|}'); if Choice<>'' then BindAddress.Text := Choice;
 if SharedMode.Checked and (HasFlag('CONNECTCLAUDE') or HasFlag('CONNECTCODEX')) then
  RaiseException('In shared mode, choose Device access to import and register each connection.');
 Choice := ExpandConstant('{param:PEER|}'); if Choice<>'' then PeerAddress.Text := Choice;
 Choice := ExpandConstant('{param:PORT|}'); if Choice<>'' then PortEdit.Text := Choice;
 Choice := ExpandConstant('{param:AUTOSTART|}'); if Choice<>'' then SignIn.Checked := CompareText(Choice,'true')=0;
 LocalMode.OnClick := @ModeChanged; SharedMode.OnClick := @ModeChanged; UpdateControls;
 EditButton := NewButton(WizardForm.ReadyPage,'Change…',0,0,93,@ChangeClick);
 EditButton.Left := WizardForm.ReadyMemo.Left; EditButton.Top := WizardForm.ReadyMemo.Top+WizardForm.ReadyMemo.Height-EditButton.Height;
 WizardForm.ReadyMemo.Height := WizardForm.ReadyMemo.Height-EditButton.Height-ScaleY(8);
 FinishText := TNewMemo.Create(WizardForm); FinishText.Parent := WizardForm.FinishedPage;
 FinishText.ReadOnly := True; FinishText.BorderStyle := bsNone; FinishText.Color := WizardForm.FinishedPage.Color;
 FinishText.ScrollBars := ssVertical; FinishText.WordWrap := True;
 FinishText.SetBounds(WizardForm.FinishedLabel.Left, WizardForm.FinishedLabel.Top, WizardForm.FinishedLabel.Width,
  WizardForm.FinishedPage.ClientHeight-WizardForm.FinishedLabel.Top-ScaleY(76));
 FinishAccess := NewButton(WizardForm.FinishedPage,'Enroll or connect a device…',0,0,186,@AccessClick);
 FinishAccess.Left := FinishText.Left; FinishAccess.Top := FinishText.Top+FinishText.Height+ScaleY(4);
 FinishClaude := NewButton(WizardForm.FinishedPage,'Connect Claude Code',0,0,138,@ClientClick);
 FinishClaude.Left := FinishText.Left; FinishClaude.Top := FinishAccess.Top;
 FinishCodex := NewButton(WizardForm.FinishedPage,'Connect Codex',0,0,132,@ClientClick);
 FinishCodex.Left := FinishText.Left+ScaleX(145); FinishCodex.Top := FinishAccess.Top;
end;

function ShouldSkipPage(PageID: Integer): Boolean;
begin Result := (PageID=ConfigPage.ID) and not Configuring and not SharedMode.Checked; end;

function NextButtonClick(PageID: Integer): Boolean;
var Issue: String;
begin
 Result := True;
 if (PageID=ModePage.ID) and (Configuring or SharedMode.Checked) then exit;
 if (PageID=ModePage.ID) or (PageID=ConfigPage.ID) then begin
  Issue := CheckPaths;
  if (Issue='') and SharedMode.Checked and ((Trim(PeerAddress.Text)='') or (Trim(BindAddress.Text)='') or (StrToIntDef(PortEdit.Text,0)<1) or (StrToIntDef(PortEdit.Text,0)>65535)) then
   Issue := 'Enter the local listen address, a concrete address for other devices, and a TCP port from 1 to 65535.';
  if (Issue='') and (Fixture<>'') and SignIn.Checked then Issue := 'The isolated fixture cannot register sign-in startup.';
  if (Issue='') and not ReadOnly then begin Detail := ''; if not SettingsCall('validate',True) then Issue := Detail; end;
  if Issue<>'' then begin
   if not WizardSilent then MsgBox(Issue,mbError,MB_OK); Result := False; exit;
  end;
  WizardForm.DirEdit.Text := ProgramPath;
 end;
end;

function UpdateReadyMemo(Space, NewLine, MemoUserInfoInfo, MemoDirInfo, MemoTypeInfo, MemoComponentsInfo, MemoGroupInfo, MemoTasksInfo: String): String;
begin
 if SharedMode.Checked then Result := 'Share memory across my computers' else Result := 'This computer only';
 Result := Result+NewLine+NewLine+'Program folder'+NewLine+Space+ProgramDir.Text+NewLine+'Data folder'+NewLine+Space+DataDir.Text;
 if SharedMode.Checked then begin
  Result := Result+NewLine+NewLine+'Listen address'+NewLine+Space+BindAddress.Text+'    Port '+PortEdit.Text+NewLine+'Address for other devices'+NewLine+Space+PeerAddress.Text;
  if SignIn.Checked then Result := Result+NewLine+'Sharing starts when you sign in.' else Result := Result+NewLine+'Sharing starts now. Sign-in startup is off.';
  Result := Result+NewLine+'Enroll and connect apps separately using Device access.';
 end else begin
  Result := Result+NewLine+NewLine+'Connect for all projects in this Windows account';
  if ModeClaude.Checked then Result := Result+NewLine+Space+'Claude Code: register Quipu3 and install Solo instructions'
  else Result := Result+NewLine+Space+'Claude Code: skip';
  if ModeCodex.Checked then Result := Result+NewLine+Space+'Codex: register Quipu3 and install Solo instructions'
  else Result := Result+NewLine+Space+'Codex: skip';
 end;
end;

function PrepareToInstall(var NeedsRestart: Boolean): String;
begin
 Result := CheckPaths;
 if (Result='') and LocalMode.Checked and (ModeClaude.Checked or ModeCodex.Checked) and not CanChangeClients then
  Result := 'The selected clients require a writable user profile inside the test root.';
 if (Result='') and (Fixture<>'') and SignIn.Checked and not ReadOnly then Result := 'The isolated fixture cannot register sign-in startup.';
 if (Result='') and not ReadOnly then begin
  Detail := ''; if not SettingsCall('validate',True) then Result := Detail;
 end;
end;

function ReserveTemp(const Dir, Prefix: String; Unique: LongWord; Buffer: String): LongWord;
 external 'GetTempFileNameW@kernel32.dll stdcall';

function PublishPointer: Boolean;
var Lines: TArrayOfString; Tmp: String;
begin
 if FileExists(InstallerFile) then begin Result := CompareText(IniValue(InstallerFile,'install','data',''),DataPath)=0; exit; end;
 SetArrayLength(Lines,3); Lines[0] := '[install]'; Lines[1] := 'format=quipu-solo-install/v1'; Lines[2] := 'data='+DataPath;
 SetLength(Tmp,260);
 if ReserveTemp(ProgramPath,'QSU',0,Tmp)=0 then begin Result := False; exit; end;
 SetLength(Tmp,Pos(#0,Tmp)-1);
 try Result := SaveStringsToUTF8File(Tmp,Lines,False) and RenameFile(Tmp,InstallerFile);
 finally if FileExists(Tmp) then DeleteFile(Tmp); end;
end;

function HostRunning(const Data: String): Boolean;
var Output: TExecOutput; Code: Integer;
begin
 Result := ExecAndCaptureOutput(Cli,'host status --data '+Quoted(Data),ExtractFileDir(Cli),SW_HIDE,ewWaitUntilTerminated,Code,Output)
  and (Code=0) and not Output.Error and (GetArrayLength(Output.StdOut)=1);
 if Result then Result := Pos('"state":"running"',Output.StdOut[0])>0;
end;

procedure CurStepChanged(Step: TSetupStep);
begin
 if (Step=ssInstall) and not IsSettings then begin
  if not ForceDirectories(ProgramPath) or not PublishPointer then RaiseException('Setup could not save its data-folder selection.');
 end;
 if Step<>ssPostInstall then exit;
 if LocalMode.Checked and ModeClaude.Checked then RecordClient('claude','skipped','Awaiting verification of the local memory settings.');
 if LocalMode.Checked and ModeCodex.Checked then RecordClient('codex','skipped','Awaiting verification of the local memory settings.');
 Cli := AddBackslash(ProgramPath)+'quipu3.exe'; Detail := '';
 if Lowercase(GetSHA256OfFile(Cli))<>'{#GetSHA256OfFile(ColleaguePayload + "/quipu3.exe")}' then begin Detail := 'The installed Quipu3 executable differs from this Setup. Run the matching Setup to repair it.'; exit; end;
 if not ReadOnly then begin
  if not SettingsCall('apply',True) then exit;
 end;
 if not SettingsCall('check',False) then begin Detail := 'Quipu3 could not verify the selected database and project registration.'; exit; end;
 if not SettingsCall('show',False) then exit;
 CaptureSettings;
 if not Configured or (LiveMode<>ModeName) or not FileExists(Cli) or (ProjectPath='') or not DirExists(ProjectPath) or not FileExists(ValOf('database')) then begin Detail := 'The stored settings did not pass the final check.'; exit; end;
 if LiveMode='shared' then begin
  if (ActiveConfig='') or not FileExists(ActiveConfig) or (ValOf('endpoint')='') then begin Detail := 'The shared endpoint or host configuration is missing.'; exit; end;
  StatusText := 'HTTPS address: '+ValOf('endpoint');
  if not HostRunning(DataPath) then begin Detail := 'The host did not confirm that sharing is running.'; exit; end;
 end else StatusText := 'Local memory database and project checked.';
 Confirmed := True;
 if (LiveMode='local') and not ReadOnly then begin
  if ModeClaude.Checked then RegisterClient('claude','');
  if ModeCodex.Checked then RegisterClient('codex','');
 end;
end;

procedure CurPageChanged(PageID: Integer);
begin
 if PageID=ModePage.ID then begin
  Configuring := False;
  if not SharedMode.Checked then WizardForm.NextButton.Caption := 'Review' else WizardForm.NextButton.Caption := 'Next';
 end;
 if PageID=ConfigPage.ID then WizardForm.NextButton.Caption := 'Review';
 if PageID=wpReady then begin
  WizardForm.PageNameLabel.Caption := 'Review your settings';
  WizardForm.PageDescriptionLabel.Caption := 'Confirm the folders, mode and sharing options for this computer.';
  WizardForm.ReadyLabel.Caption := 'Choose Change to edit these settings, or continue to apply them.';
  if IsSettings then WizardForm.NextButton.Caption := 'Apply';
 end;
 if PageID<>wpFinished then exit;
 WizardForm.FinishedLabel.Visible := False;
 FinishAccess.Visible := Confirmed and not ReadOnly;
 FinishAccess.Top := FinishText.Top+FinishText.Height+ScaleY(4);
 if SharedMode.Checked then FinishAccess.Caption := 'Enroll or connect a device…'
 else begin
  FinishAccess.Caption := 'Use a device access file…'; FinishAccess.Top := FinishAccess.Top+ScaleY(28);
 end;
 FinishClaude.Visible := Confirmed and not SharedMode.Checked and not ReadOnly;
 FinishCodex.Visible := FinishClaude.Visible;
 UpdateFinishText;
end;

procedure CancelButtonClick(PageID: Integer; var Cancel, Confirm: Boolean);
begin
 if IsSettings then Confirm := False;
end;

function GetCustomSetupExitCode: Integer;
begin
 Result := 1;
 if not Confirmed then exit;
 Result := 0;
 if LocalMode.Checked and ((ModeClaude.Checked and (ClaudeStatus<>'connected') and (ClaudeStatus<>'prepared')) or
    (ModeCodex.Checked and (CodexStatus<>'connected') and (CodexStatus<>'prepared'))) then Result := 20;
end;



procedure CurUninstallStepChanged(Step: TUninstallStep);
var Pointer, Data: String; Rc: Integer;
begin
 if Step<>usUninstall then exit;
 ProgramPath := ExpandConstant('{app}'); Cli := AddBackslash(ProgramPath)+'quipu3.exe';
 Pointer := AddBackslash(ProgramPath)+Marker;
 Data := IniValue(Pointer,'install','data','');
 if (IniValue(Pointer,'install','format','')<>'quipu-solo-install/v1') or not FullDir(Data) or
  not FileExists(Cli) or (Lowercase(GetSHA256OfFile(Cli))<>'{#GetSHA256OfFile(ColleaguePayload + "/quipu3.exe")}') then
  RaiseException('Uninstall could not verify this Quipu3 program and its saved data folder. Restore the matching Setup files and retry.');
 if not Exec(Cli,'host detach --data '+Quoted(Data),ProgramPath,SW_HIDE,ewWaitUntilTerminated,Rc) or (Rc<>0) then
  RaiseException('Quipu3 could not stop its own shared host and verify sign-in cleanup. Close Quipu3 clients and retry uninstall.');
 if not DeleteFile(Pointer) then RaiseException('The Quipu3 installation record is in use. Close Settings and retry.');
end;

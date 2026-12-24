; =====================================================================
;  MiniFirewall - Network Security Simulator            (EMU8086, .EXE)
; =====================================================================
;  A rule-based firewall SIMULATOR. It never touches a real network.
;
;  PART A  Main menu and shared input/output procedures (everyone)
;  PART B  Member 1 : rule management, duplicate/conflict detection
;  PART C  Member 2 : traffic simulation, validation, filtering
;  PART D  Member 3 : port-scan detection, log search, statistics
;
;  CODES USED EVERYWHERE
;    protocol : 0 = ANY (rules only)  1 = TCP  2 = UDP  3 = ICMP
;    action   : 1 = ALLOW             2 = BLOCK
;    "any" flags : 1 = the field matches everything, 0 = use the value
;
;  FILTERING POLICY
;    Rules are tested from rule 1 downwards. The FIRST match decides.
;    If no rule matches, the traffic is BLOCKED (default deny).
;
;  ERROR CONVENTION
;    Procedures report success with CF = 0 and failure with CF = 1.
; =====================================================================

.model small
.stack 512

.data
; ---------------------------------------------------------------------
;  RULE DATABASE : parallel arrays, up to 20 rules
;  Rule number i (0-based) uses element i of every array.
; ---------------------------------------------------------------------
ruleCnt    dw 0
ruleIP     db 80 dup(0)          ; 4 octets per rule (32-bit address)
ruleAnyIP  db 20 dup(0)          ; 1 = any source IP
rulePort   dw 20 dup(0)          ; destination port
ruleAnyPt  db 20 dup(0)          ; 1 = any port (always 1 for ICMP)
rulePro    db 20 dup(0)
ruleAct    db 20 dup(0)

; The rule being typed, edited or moved. KEEP THIS ORDER: the demo
; loader copies 10 bytes straight into this block.
nIP        db 4 dup(0)
nAnyIP     db 0
nPort      dw 0
nAnyPt     db 0
nPro       db 0
nAct       db 0

skipIdx    dw 0FFFFh             ; rule ignored by checkRule (edit)
formEdit   db 0                  ; 0 = adding, 1 = editing

; ---------------------------------------------------------------------
;  TRAFFIC LOG : parallel arrays, up to 50 records
; ---------------------------------------------------------------------
trCnt      dw 0
trSrc      db 200 dup(0)         ; source IP, 4 octets per record
trDst      db 200 dup(0)         ; destination IP, 4 octets per record
trSPort    dw 50 dup(0)          ; source port
trDPort    dw 50 dup(0)          ; destination port
trPro      db 50 dup(0)
trDec      db 50 dup(0)          ; decision (1 allow, 2 block)

; The record being typed or filtered. KEEP THIS ORDER: the demo
; loader copies 13 bytes straight into this block.
cSrc       db 4 dup(0)
cDst       db 4 dup(0)
cSPort     dw 0
cDPort     dw 0
cPro       db 0
cDec       db 0
cRule      dw 0                  ; matching rule number, 0 = default

; ---------------------------------------------------------------------
;  ANALYSIS WORK AREA
; ---------------------------------------------------------------------
threshold  dw 5                  ; distinct ports that mean "scan"
scPorts    dw 50 dup(0)          ; distinct ports found by countPorts
scCnt      dw 0
srcHits    dw 50 dup(0)          ; records per source (statistics)
scanners   dw 0
schMode    db 0                  ; search: 1 IP 2 port 3 proto 4 dec 5 all
schIP      db 4 dup(0)
schPort    dw 0
schVal     db 0
found      dw 0

; ---------------------------------------------------------------------
;  INPUT WORK AREA
; ---------------------------------------------------------------------
inBuf      db 20,0,22 dup(0)     ; DOS buffered input (function 0Ah)
ipTmp      db 4 dup(0)
allowAny   db 0                  ; 1 = "*" is accepted as "any"
askPtr     dw 0                  ; prompt to repeat after bad input
rowCnt     dw 0                  ; rows shown since the last pause

; ---------------------------------------------------------------------
;  TEXT
; ---------------------------------------------------------------------
sCRLF      db 13,10,'$'
sMenu      db '==================================================',13,10
           db '    MiniFirewall - Network Security Simulator',13,10
           db '==================================================',13,10
           db '  1. Manage firewall rules',13,10
           db '  2. Add simulated traffic',13,10
           db '  3. Re-filter stored traffic with current rules',13,10
           db '  4. Detect port scans',13,10
           db '  5. Search traffic log',13,10
           db '  6. Threat statistics report',13,10
           db '  7. Load demo data',13,10
           db '  0. Exit',13,10
           db '--------------------------------------------------',13,10
           db '  Rules stored: $'
sMenu2     db '    Traffic records: $'
sChoice    db 13,10,'  Choice: $'
sBadKey    db 13,10,'  Invalid choice.',13,10,'$'
sPause     db 13,10,'Press any key to continue...$'
sMore      db '-- press any key for more --$'
sBye       db 13,10,'Goodbye.',13,10,'$'
sYN        db ' (Y/N): $'

sRMenu     db '--- FIREWALL RULES ---',13,10
           db '  1. Add rule',13,10
           db '  2. View rules',13,10
           db '  3. Edit rule',13,10
           db '  4. Delete rule',13,10
           db '  0. Back',13,10,'$'
sAddHelp   db 13,10,'ADD RULE  (* = any, Enter alone = cancel)',13,10,'$'
sEditHelp  db 13,10,'EDIT RULE  (* = any, Enter alone = keep old value)'
           db 13,10,'$'
sAskSrc    db 'Source IP            : $'
sAskDst    db 'Destination IP       : $'
sAskSP     db 'Source port          : $'
sAskDP     db 'Destination port     : $'
sAskPro    db 'Protocol TCP/UDP/ICMP: $'
sAskAct    db 'Action ALLOW/BLOCK   : $'
sAskNo     db 'Rule number (Enter = cancel): $'
sIcmpNote  db 'ICMP has no ports, port step skipped.',13,10,'$'
eIP        db '  ! Invalid IPv4. Need 4 octets 0-255, e.g. 10.0.0.5'
           db 13,10,'$'
ePort      db '  ! Invalid port. Need a number 0-65535.',13,10,'$'
ePro       db '  ! Unsupported protocol. Use TCP, UDP or ICMP.',13,10,'$'
eAct       db '  ! Type ALLOW or BLOCK.',13,10,'$'
eNo        db '  ! No rule has that number.',13,10,'$'
eThr       db '  ! Need a number 2-50.',13,10,'$'
sRulesFull db 13,10,'Rule table is full (20 rules).',13,10,'$'
sNoRules   db 13,10,'No rules stored.',13,10,'$'
sCancel    db 13,10,'Cancelled. Nothing was changed.',13,10,'$'
sRuleOK    db 13,10,'Rule saved.',13,10,'$'
sRuleDel   db 13,10,'Rule deleted.',13,10,'$'
sAskDel    db 13,10,'Delete this rule?$'
sDup       db 13,10,'REJECTED: duplicate of this rule:',13,10,'$'
sConf      db 13,10,'REJECTED: conflicts with this rule (same traffic,'
           db ' opposite action):',13,10,'$'
sOver      db 13,10,'WARNING: overlaps this rule, which has the opposite'
           db ' action.',13,10
           db 'For traffic matching both, the lower number wins:'
           db 13,10,'$'
sAskSave   db 13,10,'Save anyway?$'
sRuleHdr   db 13,10,' No  Source IP        Protocol  Port   Action',13,10
           db '----------------------------------------------',13,10,'$'

sTrHelp    db '--- ADD TRAFFIC ---  (Enter alone = cancel)',13,10,'$'
sTrFull    db 13,10,'Traffic log is full (50 records).',13,10,'$'
sDecis     db 13,10,'Decision: $'
sByRule    db ' by rule $'
sByDef     db ' (no rule matched, default deny)$'
sAlert     db 13,10,'ALERT: possible port scan from $'
sAgain     db 13,10,'Add another record?$'
sNoTr      db 13,10,'No traffic records stored.',13,10,'$'
sRefHdr    db '--- RE-FILTER RESULTS ---',13,10,'$'
sRecord    db 'Record $'
sWas       db '   (changed)$'
sChanged   db 13,10,'Decisions changed: $'
sTrHdr     db 13,10,' No  Source IP        SPort  Destination IP   DPort'
           db '  Proto  Action',13,10
           db '----------------------------------------------------'
           db '--------------',13,10,'$'

sScanHdr   db '--- PORT-SCAN DETECTION ---',13,10
           db 'A source is flagged when it tries this many different',13,10
           db 'destination ports. Current threshold: $'
sAskThr    db 13,10,'New threshold 2-50 (Enter = keep): $'
sFlag      db 13,10,'[SCAN] $'
sTried     db ' tried $'
sPorts     db ' different ports:',13,10,'       $'
sNoScan    db 13,10,'No port scans detected.',13,10,'$'
sScanTot   db 13,10,13,10,'Suspicious sources: $'

sSMenu     db '--- SEARCH TRAFFIC LOG ---',13,10
           db '  1. By source IP',13,10
           db '  2. By destination port',13,10
           db '  3. By protocol',13,10
           db '  4. By decision',13,10
           db '  5. Show all',13,10
           db '  0. Back',13,10,'$'
sFound     db 13,10,'Matching records: $'

sRepHdr    db '--- THREAT STATISTICS REPORT ---',13,10,'$'
sTotal     db 13,10,'Total traffic   : $'
sAllowed   db 13,10,'Allowed         : $'
sBlocked   db 13,10,'Blocked         : $'
sTcp       db 13,10,'TCP records     : $'
sUdp       db 13,10,'UDP records     : $'
sIcmp      db 13,10,'ICMP records    : $'
sScanners  db 13,10,'Port scanners   : $'
sTop       db 13,10,13,10,'Most frequent sources:',13,10,'$'
sHits      db ' record(s), blocked $'

sAskDemo   db 13,10,'This replaces all current rules and traffic.'
           db ' Continue?$'
sDemoOK    db 13,10,'Demo data loaded: 5 rules, 12 traffic records.'
           db 13,10,'$'

; Fixed-width names for tables ('$' ended) ...
pAny       db 'ANY $'
pTcp       db 'TCP $'
pUdp       db 'UDP $'
pIcmp      db 'ICMP$'
aAllow     db 'ALLOW$'
aBlock     db 'BLOCK$'
; ... and the words accepted from the keyboard (0 ended)
kTcp       db 'TCP',0
kUdp       db 'UDP',0
kIcmp      db 'ICMP',0
kAllow     db 'ALLOW',0
kBlock     db 'BLOCK',0

; ---------------------------------------------------------------------
;  DEMO DATA (same byte order as the nIP... and cSrc... blocks)
; ---------------------------------------------------------------------
; rule 1: 192.168.1.100 any  any -> BLOCK
demoRules  db 192,168,1,100,0
           dw 0
           db 1,0,2
; rule 2: any TCP 80 -> ALLOW
           db 0,0,0,0,1
           dw 80
           db 0,1,1
; rule 3: any TCP 443 -> ALLOW
           db 0,0,0,0,1
           dw 443
           db 0,1,1
; rule 4: any UDP 53 -> ALLOW
           db 0,0,0,0,1
           dw 53
           db 0,2,1
; rule 5: 192.168.1.10 ICMP -> ALLOW
           db 192,168,1,10,0
           dw 0
           db 1,3,1

demoTraf   db 192,168,1,10,10,0,0,5
           dw 50001,80
           db 1
           db 192,168,1,10,10,0,0,5
           dw 50002,443
           db 1
           db 192,168,1,10,8,8,8,8
           dw 50003,53
           db 2
           db 192,168,1,10,10,0,0,5
           dw 0,0
           db 3
           db 192,168,1,100,10,0,0,5
           dw 50010,80
           db 1
           db 192,168,1,20,10,0,0,5
           dw 0,0
           db 3
; six different ports from one source = port scan
           db 203,0,113,9,10,0,0,5
           dw 40000,21
           db 1
           db 203,0,113,9,10,0,0,5
           dw 40001,22
           db 1
           db 203,0,113,9,10,0,0,5
           dw 40002,23
           db 1
           db 203,0,113,9,10,0,0,5
           dw 40003,25
           db 1
           db 203,0,113,9,10,0,0,5
           dw 40004,80
           db 1
           db 203,0,113,9,10,0,0,5
           dw 40005,3389
           db 1

.code
; #####################################################################
;  PART A - MAIN MENU AND SHARED PROCEDURES
; #####################################################################
main proc
    mov ax,@data
    mov ds,ax
    mov es,ax                    ; string instructions need ES = DS
    cld

mainLoop:
    call clrScr
    lea dx,sMenu
    call puts
    mov ax,ruleCnt
    call putNum
    lea dx,sMenu2
    call puts
    mov ax,trCnt
    call putNum
    call askChoice               ; AL = key

    cmp al,'1'
    jne mnu2
    call ruleMenu
    jmp mainLoop                 ; rule menu does its own pausing
mnu2:
    cmp al,'2'
    jne mnu3
    call addTraffic
    jmp mainPause
mnu3:
    cmp al,'3'
    jne mnu4
    call refilter
    jmp mainPause
mnu4:
    cmp al,'4'
    jne mnu5
    call scanReport
    jmp mainPause
mnu5:
    cmp al,'5'
    jne mnu6
    call searchLog
    jmp mainPause
mnu6:
    cmp al,'6'
    jne mnu7
    call statReport
    jmp mainPause
mnu7:
    cmp al,'7'
    jne mnu0
    call loadDemo
    jmp mainPause
mnu0:
    cmp al,'0'
    je mainExit
    lea dx,sBadKey
    call puts
mainPause:
    call waitKey
    jmp mainLoop

mainExit:
    lea dx,sBye
    call puts
    mov ax,4C00h
    int 21h
main endp

; ---------------------------------------------------------------- screen
clrScr proc                      ; clear screen, cursor to top left
    push ax
    mov ax,0003h
    int 10h
    pop ax
    ret
clrScr endp

puts proc                        ; print the '$' string at DS:DX
    push ax
    mov ah,9
    int 21h
    pop ax
    ret
puts endp

putc proc                        ; print the character in DL
    push ax
    mov ah,2
    int 21h
    pop ax
    ret
putc endp

newLine proc
    push dx
    lea dx,sCRLF
    call puts
    pop dx
    ret
newLine endp

gotoCol proc                     ; move cursor to column AL, same row
    push ax
    push bx
    push cx
    push dx
    push ax
    mov ah,3                     ; read cursor: DH = row, DL = column
    mov bh,0
    int 10h
    pop ax
    mov dl,al
    mov ah,2                     ; set cursor
    mov bh,0
    int 10h
    pop dx
    pop cx
    pop bx
    pop ax
    ret
gotoCol endp

putNum proc                      ; print AX as unsigned decimal
    push ax
    push bx
    push cx
    push dx
    mov cx,0
    mov bx,10
pnDiv:
    mov dx,0
    div bx                       ; digits come out in reverse order,
    push dx                      ; so stack them
    inc cx
    cmp ax,0
    jne pnDiv
pnOut:
    pop dx
    add dl,'0'
    call putc
    loop pnOut
    pop dx
    pop cx
    pop bx
    pop ax
    ret
putNum endp

putIP proc                       ; print the 4 octets at SI as a.b.c.d
    push ax
    push cx
    push dx
    push si
    mov cx,4
piNext:
    mov al,[si]
    mov ah,0
    call putNum
    inc si
    cmp cx,1
    je piSkip                    ; no dot after the last octet
    mov dl,'.'
    call putc
piSkip:
    loop piNext
    pop si
    pop dx
    pop cx
    pop ax
    ret
putIP endp

putProto proc                    ; print the name of protocol AL
    push dx
    lea dx,pAny
    cmp al,0
    je ppOut
    lea dx,pTcp
    cmp al,1
    je ppOut
    lea dx,pUdp
    cmp al,2
    je ppOut
    lea dx,pIcmp
ppOut:
    call puts
    pop dx
    ret
putProto endp

putAct proc                      ; print the name of action AL
    push dx
    lea dx,aAllow
    cmp al,1
    je paOut
    lea dx,aBlock
paOut:
    call puts
    pop dx
    ret
putAct endp

; ------------------------------------------------------------- keyboard
readKey proc                     ; AL = one key, echoed
    mov ah,1
    int 21h
    ret
readKey endp

waitKey proc
    push ax
    push dx
    lea dx,sPause
    call puts
    mov ah,8                     ; key without echo
    int 21h
    pop dx
    pop ax
    ret
waitKey endp

askChoice proc                   ; show "Choice:", AL = key
    push dx
    lea dx,sChoice
    call puts
    call readKey
    call newLine
    pop dx
    ret
askChoice endp

rowPause proc                    ; pause after every 15 table rows
    push ax
    push dx
    inc rowCnt
    cmp rowCnt,15
    jb rpOut
    mov rowCnt,0
    lea dx,sMore
    call puts
    mov ah,8
    int 21h
    call newLine
rpOut:
    pop dx
    pop ax
    ret
rowPause endp

askYN proc                       ; DX = question. CF = 0 yes, CF = 1 no
    push ax
ynAsk:
    call puts
    push dx
    lea dx,sYN
    call puts
    pop dx
    call readKey
    call newLine
    and al,0DFh                  ; to upper case
    cmp al,'Y'
    je ynYes
    cmp al,'N'
    jne ynAsk
    pop ax
    stc
    ret
ynYes:
    pop ax
    clc
    ret
askYN endp

; readLine: read a line, drop outer spaces, make it upper case.
;   Out: SI = first character, text ends with 0
;        ZF = 1 if the line is blank
readLine proc
    push ax
    push bx
    push dx
    lea dx,inBuf
    mov ah,0Ah
    int 21h
    call newLine
    lea si,inBuf
    mov bl,[si+1]                ; number of characters typed
    mov bh,0
    add si,2
    mov byte ptr [si+bx],0       ; replace the CR with 0
rlTail:                          ; trim trailing spaces
    cmp bx,0
    je rlHead
    cmp byte ptr [si+bx-1],' '
    jne rlHead
    dec bx
    mov byte ptr [si+bx],0
    jmp rlTail
rlHead:                          ; trim leading spaces
    cmp byte ptr [si],' '
    jne rlCase
    inc si
    jmp rlHead
rlCase:
    mov bx,si
rlUp:
    mov al,[bx]
    cmp al,0
    je rlEnd
    cmp al,'a'
    jb rlNext
    cmp al,'z'
    ja rlNext
    sub al,32
    mov [bx],al
rlNext:
    inc bx
    jmp rlUp
rlEnd:
    pop dx
    pop bx
    pop ax
    cmp byte ptr [si],0          ; sets ZF for the caller
    ret
readLine endp

; strEq: compare the 0-ended strings at SI and DI. ZF = 1 if equal
strEq proc
    push ax
    push si
    push di
seNext:
    mov al,[si]
    cmp al,[di]
    jne seOut                    ; ZF = 0
    cmp al,0
    je seOut                     ; ZF = 1, both ended together
    inc si
    inc di
    jmp seNext
seOut:
    pop di
    pop si
    pop ax
    ret
strEq endp

; parseNum: read decimal digits at SI
;   Out: AX = value (0-65535), CX = digit count, SI = after the digits
;        CF = 1 if there is no digit or the value is above 65535
parseNum proc
    push bx
    push dx
    mov ax,0
    mov cx,0
nuNext:
    mov bl,[si]
    cmp bl,'0'
    jb nuEnd
    cmp bl,'9'
    ja nuEnd
    sub bl,'0'
    mov bh,0
    mov dx,10
    mul dx                       ; DX:AX = AX * 10
    jc nuBad                     ; CF = 1 when DX is not 0
    add ax,bx
    jc nuBad
    inc si
    inc cx
    jmp nuNext
nuEnd:
    cmp cx,0
    je nuBad
    pop dx
    pop bx
    clc
    ret
nuBad:
    pop dx
    pop bx
    stc
    ret
parseNum endp

; parseIP: turn "a.b.c.d" at SI into 4 octets at DI (32-bit address)
;   CF = 1 if invalid; DI's old contents are then left untouched
parseIP proc
    push ax
    push bx
    push cx
    push si
    push di
    mov bx,0                     ; octet index
ipNext:
    call parseNum
    jc ipBad
    cmp cx,3                     ; at most 3 digits per octet
    ja ipBad
    cmp ax,255
    ja ipBad
    mov ipTmp[bx],al
    inc bx
    cmp bx,4
    je ipLast
    cmp byte ptr [si],'.'        ; a dot must follow octets 1 to 3
    jne ipBad
    inc si
    jmp ipNext
ipLast:
    cmp byte ptr [si],0          ; nothing may follow octet 4
    jne ipBad
    lea si,ipTmp
    mov cx,4
    rep movsb
    pop di
    pop si
    pop cx
    pop bx
    pop ax
    clc
    ret
ipBad:
    pop di
    pop si
    pop cx
    pop bx
    pop ax
    stc
    ret
parseIP endp

; ---------------------------------------------------------------------
;  VALIDATED QUESTIONS. Each repeats until the answer is acceptable.
;   In : DX = prompt, allowAny = 1 if "*" is accepted
;   Out: BL = 0 value entered, 1 blank line, 2 "*" typed
; ---------------------------------------------------------------------
isStar proc                      ; ZF = 1 if "*" typed and allowed
    cmp allowAny,1
    jne stOut
    cmp byte ptr [si],'*'
    jne stOut
    cmp byte ptr [si+1],0
stOut:
    ret
isStar endp

askIP proc                       ; DI = where to store the 4 octets
    push si
    mov askPtr,dx
aiAsk:
    mov dx,askPtr
    call puts
    call readLine
    mov bl,1
    jz aiOut
    call isStar
    mov bl,2
    jz aiOut
    call parseIP
    mov bl,0
    jnc aiOut
    lea dx,eIP
    call puts
    jmp aiAsk
aiOut:
    pop si
    ret
askIP endp

askPort proc                     ; Out: AX = port when BL = 0
    push cx
    push si
    mov askPtr,dx
apAsk:
    mov dx,askPtr
    call puts
    call readLine
    mov bl,1
    jz apOut
    call isStar
    mov bl,2
    jz apOut
    call parseNum
    jc apBad
    cmp byte ptr [si],0          ; reject text such as 80X
    mov bl,0
    je apOut
apBad:
    lea dx,ePort
    call puts
    jmp apAsk
apOut:
    pop si
    pop cx
    ret
askPort endp

askProto proc                    ; Out: AL = 1, 2 or 3 when BL = 0
    push si
    push di
    mov askPtr,dx
aoAsk:
    mov dx,askPtr
    call puts
    call readLine
    mov bl,1
    jz aoOut
    call isStar
    mov bl,2
    jz aoOut
    mov bl,0
    mov al,1
    lea di,kTcp
    call strEq
    je aoOut
    mov al,2
    lea di,kUdp
    call strEq
    je aoOut
    mov al,3
    lea di,kIcmp
    call strEq
    je aoOut
    lea dx,ePro
    call puts
    jmp aoAsk
aoOut:
    pop di
    pop si
    ret
askProto endp

askAct proc                      ; Out: AL = 1 or 2 when BL = 0
    push si
    push di
    mov askPtr,dx
acAsk:
    mov dx,askPtr
    call puts
    call readLine
    mov bl,1
    jz acOut
    mov bl,0
    mov al,1
    lea di,kAllow
    call strEq
    je acOut
    mov al,2
    lea di,kBlock
    call strEq
    je acOut
    lea dx,eAct
    call puts
    jmp acAsk
acOut:
    pop di
    pop si
    ret
askAct endp

; #####################################################################
;  PART B - MEMBER 1 : RULE MANAGEMENT AND CONFLICT DETECTION
; #####################################################################
ruleMenu proc
rmLoop:
    call clrScr
    lea dx,sRMenu
    call puts
    call askChoice
    cmp al,'1'
    jne rm2
    call addRule
    jmp rmPause
rm2:
    cmp al,'2'
    jne rm3
    call viewRules
    jmp rmPause
rm3:
    cmp al,'3'
    jne rm4
    call editRule
    jmp rmPause
rm4:
    cmp al,'4'
    jne rm0
    call delRule
    jmp rmPause
rm0:
    cmp al,'0'
    je rmOut
    lea dx,sBadKey
    call puts
rmPause:
    call waitKey
    jmp rmLoop
rmOut:
    ret
ruleMenu endp

; loadRule: copy stored rule SI into the n... variables
loadRule proc
    push ax
    push cx
    push si
    push di
    mov al,ruleAnyIP[si]
    mov nAnyIP,al
    mov al,ruleAnyPt[si]
    mov nAnyPt,al
    mov al,rulePro[si]
    mov nPro,al
    mov al,ruleAct[si]
    mov nAct,al
    shl si,1                     ; word index
    mov ax,rulePort[si]
    mov nPort,ax
    shl si,1                     ; 4-byte index
    add si,offset ruleIP
    lea di,nIP
    mov cx,4
    rep movsb
    pop di
    pop si
    pop cx
    pop ax
    ret
loadRule endp

; saveRule: copy the n... variables into stored rule SI
saveRule proc
    push ax
    push cx
    push si
    push di
    mov al,nAnyIP
    mov ruleAnyIP[si],al
    mov al,nAnyPt
    mov ruleAnyPt[si],al
    mov al,nPro
    mov rulePro[si],al
    mov al,nAct
    mov ruleAct[si],al
    shl si,1
    mov ax,nPort
    mov rulePort[si],ax
    shl si,1
    mov di,si
    add di,offset ruleIP
    lea si,nIP
    mov cx,4
    rep movsb
    pop di
    pop si
    pop cx
    pop ax
    ret
saveRule endp

; showRule: print stored rule SI as one table row
showRule proc
    push ax
    push dx
    push si
    push di
    mov di,si                    ; DI = rule index
    mov al,1
    call gotoCol
    mov ax,di
    inc ax
    call putNum
    mov al,5
    call gotoCol
    cmp ruleAnyIP[di],1
    je srAnyIP
    shl si,1
    shl si,1
    add si,offset ruleIP
    call putIP
    jmp srPro
srAnyIP:
    lea dx,pAny
    call puts
srPro:
    mov al,22
    call gotoCol
    mov al,rulePro[di]
    call putProto
    mov al,32
    call gotoCol
    cmp rulePro[di],3
    je srNoPort
    cmp ruleAnyPt[di],1
    je srAnyPt
    mov si,di
    shl si,1
    mov ax,rulePort[si]
    call putNum
    jmp srAct
srNoPort:
    mov dl,'-'
    call putc
    jmp srAct
srAnyPt:
    lea dx,pAny
    call puts
srAct:
    mov al,39
    call gotoCol
    mov al,ruleAct[di]
    call putAct
    call newLine
    pop di
    pop si
    pop dx
    pop ax
    ret
showRule endp

viewRules proc
    cmp ruleCnt,0
    jne vrGo
    lea dx,sNoRules
    call puts
    ret
vrGo:
    lea dx,sRuleHdr
    call puts
    mov rowCnt,0
    mov si,0
vrNext:
    call showRule
    inc si
    cmp si,ruleCnt
    jae vrOut
    call rowPause
    jmp vrNext
vrOut:
    ret
viewRules endp

; ruleForm: ask for every field of a rule into the n... variables.
;   formEdit = 0 : blank line cancels      (CF = 1)
;   formEdit = 1 : blank line keeps the value already in n...
ruleForm proc
    mov allowAny,1
; --- source IP
    lea dx,sAskSrc
    lea di,nIP
    call askIP
    cmp bl,1
    je rfIpBlank
    mov nAnyIP,0
    cmp bl,2
    jne rfProto
    mov nAnyIP,1                 ; "any" is stored as flag + 0.0.0.0
    mov word ptr nIP,0
    mov word ptr nIP+2,0
    jmp rfProto
rfIpBlank:
    cmp formEdit,1
    je rfProto
    jmp rfCancel
; --- protocol
rfProto:
    lea dx,sAskPro
    call askProto
    cmp bl,1
    je rfProBlank
    cmp bl,2
    jne rfProSet
    mov al,0
rfProSet:
    mov nPro,al
    jmp rfPort
rfProBlank:
    cmp formEdit,1
    je rfPort
    jmp rfCancel
; --- port (ICMP has none)
rfPort:
    cmp nPro,3
    jne rfPortAsk
    mov nPort,0
    mov nAnyPt,1
    lea dx,sIcmpNote
    call puts
    jmp rfAct
rfPortAsk:
    lea dx,sAskDP
    call askPort
    cmp bl,1
    je rfPortBlank
    cmp bl,2
    je rfPortAny
    mov nPort,ax
    mov nAnyPt,0
    jmp rfAct
rfPortAny:
    mov nPort,0
    mov nAnyPt,1
    jmp rfAct
rfPortBlank:
    cmp formEdit,1
    jne rfCancel
; --- action
rfAct:
    lea dx,sAskAct
    call askAct
    cmp bl,1
    je rfActBlank
    mov nAct,al
    clc
    ret
rfActBlank:
    cmp formEdit,1
    jne rfCancel
    clc
    ret
rfCancel:
    stc
    ret
ruleForm endp

; sameRuleIP: ZF = 1 if stored rule SI has the same IP octets as nIP
sameRuleIP proc
    push cx
    push si
    push di
    shl si,1
    shl si,1
    add si,offset ruleIP
    lea di,nIP
    mov cx,4
    repe cmpsb
    pop di
    pop si
    pop cx
    ret
sameRuleIP endp

; sameCond: ZF = 1 if stored rule SI and the new rule describe exactly
; the same traffic (IP, protocol and port)
sameCond proc
    push ax
    push bx
    mov al,nAnyIP
    cmp al,ruleAnyIP[si]
    jne scoOut
    call sameRuleIP
    jne scoOut
    mov al,nPro
    cmp al,rulePro[si]
    jne scoOut
    mov al,nAnyPt
    cmp al,ruleAnyPt[si]
    jne scoOut
    mov bx,si
    shl bx,1
    mov ax,nPort
    cmp ax,rulePort[bx]
scoOut:
    pop bx
    pop ax
    ret
sameCond endp

; overlap: CF = 0 if at least one packet could match BOTH stored rule
; SI and the new rule, CF = 1 if that is impossible
overlap proc
    push ax
    push bx
; --- source IP
    cmp nAnyIP,1
    je ovPro
    cmp ruleAnyIP[si],1
    je ovPro
    call sameRuleIP
    jne ovNo
; --- protocol
ovPro:
    mov al,nPro
    mov ah,rulePro[si]
    cmp al,0
    je ovIcmp
    cmp ah,0
    je ovIcmp
    cmp al,ah
    jne ovNo
; --- a rule with a port number can never match ICMP
ovIcmp:
    cmp al,3
    jne ovIcmp2
    cmp ruleAnyPt[si],0
    je ovNo
ovIcmp2:
    cmp ah,3
    jne ovPort
    cmp nAnyPt,0
    je ovNo
; --- port
ovPort:
    cmp nAnyPt,1
    je ovYes
    cmp ruleAnyPt[si],1
    je ovYes
    mov bx,si
    shl bx,1
    mov ax,nPort
    cmp ax,rulePort[bx]
    jne ovNo
ovYes:
    pop bx
    pop ax
    clc
    ret
ovNo:
    pop bx
    pop ax
    stc
    ret
overlap endp

; checkRule: compare the new rule with every stored rule but skipIdx
;   Out: AL = 0 no problem
;             1 duplicate (same traffic, same action)
;             2 conflict  (same traffic, opposite action)
;             3 overlap   (some shared traffic, opposite action)
;        SI = the stored rule concerned when AL is not 0
checkRule proc
    push bx
; pass 1: identical conditions
    mov si,0
ckExact:
    cmp si,ruleCnt
    jae ckPass2
    cmp si,skipIdx
    je ckExNext
    call sameCond
    jne ckExNext
    mov bl,nAct
    cmp bl,ruleAct[si]
    mov al,1
    je ckOut
    mov al,2
    jmp ckOut
ckExNext:
    inc si
    jmp ckExact
; pass 2: partly shared conditions, opposite action
ckPass2:
    mov si,0
ckOver:
    cmp si,ruleCnt
    jae ckClean
    cmp si,skipIdx
    je ckOvNext
    mov bl,nAct
    cmp bl,ruleAct[si]
    je ckOvNext
    call overlap
    jc ckOvNext
    mov al,3
    jmp ckOut
ckOvNext:
    inc si
    jmp ckOver
ckClean:
    mov al,0
ckOut:
    pop bx
    ret
checkRule endp

; approveRule: run checkRule and tell the user about the result
;   CF = 0 the rule may be saved, CF = 1 it may not
approveRule proc
    push ax
    push dx
    push si
    call checkRule
    cmp al,0
    je arYes
    lea dx,sDup
    cmp al,1
    je arShow
    lea dx,sConf
    cmp al,2
    je arShow
    lea dx,sOver
arShow:
    call puts
    lea dx,sRuleHdr
    call puts
    call showRule
    cmp al,3
    jne arNo
    lea dx,sAskSave
    call askYN
    jc arCancel
arYes:
    pop si
    pop dx
    pop ax
    clc
    ret
arCancel:
    lea dx,sCancel
    call puts
arNo:
    pop si
    pop dx
    pop ax
    stc
    ret
approveRule endp

addRule proc
    cmp ruleCnt,20
    jb adGo
    lea dx,sRulesFull
    call puts
    ret
adGo:
    lea dx,sAddHelp
    call puts
    mov formEdit,0
    mov skipIdx,0FFFFh           ; compare with every rule
    call ruleForm
    jc adCancel
    call approveRule
    jc adOut
    mov si,ruleCnt
    call saveRule
    inc ruleCnt
    lea dx,sRuleOK
    call puts
adOut:
    ret
adCancel:
    lea dx,sCancel
    call puts
    ret
addRule endp

; pickRule: show the rules and ask for a number
;   CF = 0 : SI = rule index.  CF = 1 : no rules, or cancelled
pickRule proc
    push ax
    push bx
    push dx
    call viewRules
    cmp ruleCnt,0
    je pkNo
    mov allowAny,0
pkAsk:
    call newLine
    lea dx,sAskNo
    call puts
    call readLine
    jz pkCancel
    call parseNum
    jc pkBad
    cmp byte ptr [si],0
    jne pkBad
    cmp ax,1
    jb pkBad
    cmp ax,ruleCnt
    ja pkBad
    dec ax
    mov si,ax
    pop dx
    pop bx
    pop ax
    clc
    ret
pkBad:
    lea dx,eNo
    call puts
    jmp pkAsk
pkCancel:
    lea dx,sCancel
    call puts
pkNo:
    pop dx
    pop bx
    pop ax
    stc
    ret
pickRule endp

editRule proc
    call pickRule
    jc edOut
    mov skipIdx,si               ; do not compare a rule with itself
    call loadRule                ; old values are the defaults
    lea dx,sEditHelp
    call puts
    mov formEdit,1
    push si
    call ruleForm
    pop si
    call approveRule
    jc edOut
    call saveRule
    lea dx,sRuleOK
    call puts
edOut:
    ret
editRule endp

delRule proc
    call pickRule
    jc dlOut
    lea dx,sRuleHdr
    call puts
    call showRule
    lea dx,sAskDel
    call askYN
    jc dlCancel
dlShift:                         ; move every later rule up one place
    inc si
    cmp si,ruleCnt
    jae dlDone
    call loadRule
    dec si
    call saveRule
    inc si
    jmp dlShift
dlDone:
    dec ruleCnt
    lea dx,sRuleDel
    call puts
dlOut:
    ret
dlCancel:
    lea dx,sCancel
    call puts
    ret
delRule endp

; #####################################################################
;  PART C - MEMBER 2 : TRAFFIC SIMULATION AND FILTERING
; #####################################################################

; filter: decide the record in the c... variables.
;   Out: cDec = 1 allow / 2 block, cRule = rule number (0 = default)
filter proc
    push ax
    push bx
    push cx
    push si
    push di
    mov bx,0                     ; BX = rule index
flNext:
    cmp bx,ruleCnt
    jae flDefault
; --- source IP
    cmp ruleAnyIP[bx],1
    je flPro
    mov si,bx
    shl si,1
    shl si,1
    add si,offset ruleIP
    lea di,cSrc
    mov cx,4
    repe cmpsb
    jne flFail
; --- protocol
flPro:
    mov al,rulePro[bx]
    cmp al,0
    je flPort
    cmp al,cPro
    jne flFail
; --- destination port
flPort:
    cmp ruleAnyPt[bx],1
    je flMatch
    cmp cPro,3                   ; ICMP has no port to compare
    je flFail
    mov si,bx
    shl si,1
    mov ax,rulePort[si]
    cmp ax,cDPort
    je flMatch
flFail:
    inc bx
    jmp flNext
flMatch:
    mov al,ruleAct[bx]
    mov cDec,al
    inc bx
    mov cRule,bx
    jmp flOut
flDefault:
    mov cDec,2                   ; default deny
    mov cRule,0
flOut:
    pop di
    pop si
    pop cx
    pop bx
    pop ax
    ret
filter endp

; storeTraffic: append the c... record to the log (caller checks space)
storeTraffic proc
    push ax
    push bx
    push cx
    push si
    push di
    mov bx,trCnt
    mov al,cPro
    mov trPro[bx],al
    mov al,cDec
    mov trDec[bx],al
    shl bx,1                     ; word index
    mov ax,cSPort
    mov trSPort[bx],ax
    mov ax,cDPort
    mov trDPort[bx],ax
    shl bx,1                     ; 4-byte index
    lea si,cSrc
    mov di,bx
    add di,offset trSrc
    mov cx,4
    rep movsb
    lea si,cDst
    mov di,bx
    add di,offset trDst
    mov cx,4
    rep movsb
    inc trCnt
    pop di
    pop si
    pop cx
    pop bx
    pop ax
    ret
storeTraffic endp

; showDecision: print "ALLOW by rule n" or the default-deny text
showDecision proc
    push ax
    push dx
    mov al,cDec
    call putAct
    cmp cRule,0
    je sdDef
    lea dx,sByRule
    call puts
    mov ax,cRule
    call putNum
    jmp sdOut
sdDef:
    lea dx,sByDef
    call puts
sdOut:
    pop dx
    pop ax
    ret
showDecision endp

addTraffic proc
    call clrScr
atLoop:
    cmp trCnt,50
    jb atGo
    lea dx,sTrFull
    call puts
    ret
atGo:
    lea dx,sTrHelp
    call puts
    mov allowAny,0               ; real packets have no "any" fields
    lea dx,sAskSrc
    lea di,cSrc
    call askIP
    cmp bl,1
    jne atDst
    jmp atCancel            ; too far for a short jump
atDst:
    lea dx,sAskDst
    lea di,cDst
    call askIP
    cmp bl,1
    jne atPro
    jmp atCancel            ; too far for a short jump
atPro:
    lea dx,sAskPro
    call askProto
    cmp bl,1
    jne atProOK
    jmp atCancel            ; too far for a short jump
atProOK:
    mov cPro,al
    mov cSPort,0
    mov cDPort,0
    cmp al,3
    jne atPorts
    lea dx,sIcmpNote
    call puts
    jmp atFilter
atPorts:
    lea dx,sAskSP
    call askPort
    cmp bl,1
    je atCancel
    mov cSPort,ax
    lea dx,sAskDP
    call askPort
    cmp bl,1
    je atCancel
    mov cDPort,ax
atFilter:
    call filter
    mov si,trCnt                 ; SI = index of the new record
    call storeTraffic
    lea dx,sDecis
    call puts
    call showDecision
    cmp cPro,3
    je atMore
    call countPorts              ; warn at once if this looks like a scan
    mov ax,scCnt
    cmp ax,threshold
    jb atMore
    lea dx,sAlert
    call puts
    lea si,cSrc
    call putIP
atMore:
    call newLine
    lea dx,sAgain
    call askYN
    jc atOut
    call newLine
    jmp atLoop
atCancel:
    lea dx,sCancel
    call puts
atOut:
    ret
addTraffic endp

; loadTraffic: copy the fields the filter needs from record SI to c...
loadTraffic proc
    push ax
    push cx
    push si
    push di
    mov al,trPro[si]
    mov cPro,al
    shl si,1
    mov ax,trDPort[si]
    mov cDPort,ax
    shl si,1
    add si,offset trSrc
    lea di,cSrc
    mov cx,4
    rep movsb
    pop di
    pop si
    pop cx
    pop ax
    ret
loadTraffic endp

; refilter: apply the current rules to every stored record
refilter proc
    call clrScr
    cmp trCnt,0
    jne rtGo
    lea dx,sNoTr
    call puts
    ret
rtGo:
    lea dx,sRefHdr
    call puts
    mov rowCnt,0
    mov found,0                  ; counts changed decisions
    mov si,0
rtNext:
    call loadTraffic
    call filter
    lea dx,sRecord
    call puts
    mov ax,si
    inc ax
    call putNum
    mov al,11
    call gotoCol
    call showDecision
    mov al,cDec
    cmp al,trDec[si]
    je rtSame
    mov trDec[si],al
    inc found
    lea dx,sWas
    call puts
rtSame:
    call newLine
    inc si
    cmp si,trCnt
    jae rtOut
    call rowPause
    jmp rtNext
rtOut:
    lea dx,sChanged
    call puts
    mov ax,found
    call putNum
    call newLine
    ret
refilter endp

; loadDemo: replace everything with the built-in rules and traffic
loadDemo proc
    lea dx,sAskDemo
    call askYN
    jnc ldGo
    lea dx,sCancel
    call puts
    ret
ldGo:
    mov ruleCnt,0
    mov trCnt,0
    lea bx,demoRules
ldRule:
    mov si,bx
    lea di,nIP
    mov cx,10
    rep movsb
    mov si,ruleCnt
    call saveRule
    inc ruleCnt
    add bx,10
    cmp ruleCnt,5
    jb ldRule
    lea bx,demoTraf
ldTraf:
    mov si,bx
    lea di,cSrc
    mov cx,13
    rep movsb
    call filter
    call storeTraffic
    add bx,13
    cmp trCnt,12
    jb ldTraf
    lea dx,sDemoOK
    call puts
    ret
loadDemo endp

; #####################################################################
;  PART D - MEMBER 3 : SCANS, LOG SEARCH AND STATISTICS
; #####################################################################

; sameSrc: ZF = 1 if records SI and DI have the same source IP
sameSrc proc
    push cx
    push si
    push di
    shl si,1
    shl si,1
    add si,offset trSrc
    shl di,1
    shl di,1
    add di,offset trSrc
    mov cx,4
    repe cmpsb
    pop di
    pop si
    pop cx
    ret
sameSrc endp

; isFirst: CF = 0 if record SI is the first one from its source.
; Used to handle each source only once.
isFirst proc
    push di
    mov di,0
ifNext:
    cmp di,si
    jae ifYes
    call sameSrc
    je ifNo
    inc di
    jmp ifNext
ifYes:
    pop di
    clc
    ret
ifNo:
    pop di
    stc
    ret
isFirst endp

; countPorts: collect the distinct destination ports tried by the source
; of record SI. ICMP records are ignored.
;   Out: scCnt = how many, scPorts = the list
countPorts proc
    push ax
    push bx
    push di
    mov scCnt,0
    mov di,0                     ; DI = record being examined
cpNext:
    cmp di,trCnt
    jae cpOut
    cmp trPro[di],3
    je cpSkip
    call sameSrc
    jne cpSkip
    mov bx,di
    shl bx,1
    mov ax,trDPort[bx]
    mov bx,0                     ; is this port already in the list?
cpLook:
    cmp bx,scCnt
    jae cpNew
    push bx
    shl bx,1
    cmp ax,scPorts[bx]
    pop bx                       ; POP does not change the flags
    je cpSkip
    inc bx
    jmp cpLook
cpNew:
    shl bx,1
    mov scPorts[bx],ax
    inc scCnt
cpSkip:
    inc di
    jmp cpNext
cpOut:
    pop di
    pop bx
    pop ax
    ret
countPorts endp

scanReport proc
    call clrScr
    lea dx,sScanHdr
    call puts
    mov ax,threshold
    call putNum
srAsk:
    lea dx,sAskThr
    call puts
    call readLine
    jz srGo
    call parseNum
    jc srBad
    cmp byte ptr [si],0
    jne srBad
    cmp ax,2
    jb srBad
    cmp ax,50
    ja srBad
    mov threshold,ax
    jmp srGo
srBad:
    lea dx,eThr
    call puts
    jmp srAsk
srGo:
    mov scanners,0
    mov si,0
srNext:
    cmp si,trCnt
    jae srDone
    call isFirst
    jc srSkip
    call countPorts
    mov ax,scCnt
    cmp ax,threshold
    jb srSkip
    inc scanners
    call showScan
srSkip:
    inc si
    jmp srNext
srDone:
    cmp scanners,0
    jne srTotal
    lea dx,sNoScan
    call puts
    ret
srTotal:
    lea dx,sScanTot
    call puts
    mov ax,scanners
    call putNum
    call newLine
    ret
scanReport endp

; showScan: print the source of record SI and its list in scPorts
showScan proc
    push ax
    push bx
    push cx
    push dx
    push si
    lea dx,sFlag
    call puts
    shl si,1
    shl si,1
    add si,offset trSrc
    call putIP
    lea dx,sTried
    call puts
    mov ax,scCnt
    call putNum
    lea dx,sPorts
    call puts
    mov bx,0
    mov cx,scCnt
ssNext:
    mov ax,scPorts[bx]
    call putNum
    mov dl,' '
    call putc
    add bx,2
    loop ssNext
    pop si
    pop dx
    pop cx
    pop bx
    pop ax
    ret
showScan endp

; showTraffic: print record SI as one table row
showTraffic proc
    push ax
    push bx
    push dx
    push si
    mov bx,si                    ; BX = record index
    mov al,1
    call gotoCol
    mov ax,bx
    inc ax
    call putNum
    mov al,5
    call gotoCol
    shl si,1
    shl si,1
    push si
    add si,offset trSrc
    call putIP
    mov al,29
    call gotoCol
    pop si
    add si,offset trDst
    call putIP
    mov si,bx
    shl si,1
    cmp trPro[bx],3
    je stIcmp
    mov al,22
    call gotoCol
    mov ax,trSPort[si]
    call putNum
    mov al,46
    call gotoCol
    mov ax,trDPort[si]
    call putNum
    jmp stPro
stIcmp:
    mov dl,'-'
    mov al,22
    call gotoCol
    call putc
    mov al,46
    call gotoCol
    call putc
stPro:
    mov al,53
    call gotoCol
    mov al,trPro[bx]
    call putProto
    mov al,60
    call gotoCol
    mov al,trDec[bx]
    call putAct
    call newLine
    pop si
    pop dx
    pop bx
    pop ax
    ret
showTraffic endp

; matchRec: ZF = 1 if record SI satisfies the current search
matchRec proc
    push ax
    push cx
    push si
    push di
    cmp schMode,1
    je maIP
    cmp schMode,2
    je maPort
    cmp schMode,3
    je maPro
    cmp schMode,4
    je maDec
    cmp al,al                    ; mode 5: everything matches (ZF = 1)
    jmp maOut
maIP:
    shl si,1
    shl si,1
    add si,offset trSrc
    lea di,schIP
    mov cx,4
    repe cmpsb
    jmp maOut
maPort:
    cmp trPro[si],3              ; ICMP never matches a port search
    je maNo
    shl si,1
    mov ax,trDPort[si]
    cmp ax,schPort
    jmp maOut
maNo:
    cmp trPro[si],0              ; never 0, so ZF = 0
    jmp maOut
maPro:
    mov al,schVal
    cmp al,trPro[si]
    jmp maOut
maDec:
    mov al,schVal
    cmp al,trDec[si]
maOut:
    pop di
    pop si
    pop cx
    pop ax
    ret
matchRec endp

searchLog proc
    call clrScr
    cmp trCnt,0
    jne slMenu
    lea dx,sNoTr
    call puts
    ret
slMenu:
    lea dx,sSMenu
    call puts
    call askChoice
    mov allowAny,0
    cmp al,'0'
    jne sl1
    ret
sl1:
    cmp al,'1'
    jne sl2
    mov schMode,1
    lea dx,sAskSrc
    lea di,schIP
    call askIP
    jmp slAsked
sl2:
    cmp al,'2'
    jne sl3
    mov schMode,2
    lea dx,sAskDP
    call askPort
    mov schPort,ax
    jmp slAsked
sl3:
    cmp al,'3'
    jne sl4
    mov schMode,3
    lea dx,sAskPro
    call askProto
    mov schVal,al
    jmp slAsked
sl4:
    cmp al,'4'
    jne sl5
    mov schMode,4
    lea dx,sAskAct
    call askAct
    mov schVal,al
    jmp slAsked
sl5:
    mov schMode,5
    cmp al,'5'
    je slRun
    lea dx,sBadKey
    call puts
    ret
slAsked:
    cmp bl,1                     ; blank answer cancels the search
    jne slRun
    lea dx,sCancel
    call puts
    ret
slRun:
    lea dx,sTrHdr
    call puts
    mov rowCnt,0
    mov found,0
    mov si,0
slNext:
    cmp si,trCnt
    jae slDone
    call matchRec
    jne slSkip
    cmp found,0
    je slShow                    ; no pause before the first row
    call rowPause
slShow:
    call showTraffic
    inc found
slSkip:
    inc si
    jmp slNext
slDone:
    lea dx,sFound
    call puts
    mov ax,found
    call putNum
    call newLine
    ret
searchLog endp

; countVal: count log bytes equal to AL in the array at BX
;   Out: AX = count
countVal proc
    push bx
    push cx
    push dx
    mov dx,0
    mov cx,trCnt
    jcxz cvOut
cvNext:
    cmp al,[bx]
    jne cvSkip
    inc dx
cvSkip:
    inc bx
    loop cvNext
cvOut:
    mov ax,dx
    pop dx
    pop cx
    pop bx
    ret
countVal endp

; putPct: print " (n%)" for AX out of trCnt
putPct proc
    push ax
    push bx
    push dx
    push ax
    mov dl,' '
    call putc
    mov dl,'('
    call putc
    pop ax
    mov bx,100
    mul bx
    mov bx,trCnt
    shr bx,1
    add ax,bx                    ; add half the divisor to round
    div trCnt                    ; AX = count * 100 / total
    call putNum
    mov dl,'%'
    call putc
    mov dl,')'
    call putc
    pop dx
    pop bx
    pop ax
    ret
putPct endp

statReport proc
    call clrScr
    cmp trCnt,0
    jne stGo
    lea dx,sNoTr
    call puts
    ret
stGo:
    lea dx,sRepHdr
    call puts
    lea dx,sTotal
    call puts
    mov ax,trCnt
    call putNum
; --- decisions
    lea dx,sAllowed
    call puts
    lea bx,trDec
    mov al,1
    call countVal
    call putNum
    lea dx,sBlocked
    call puts
    mov al,2
    call countVal
    call putNum
    call putPct
; --- protocols
    lea bx,trPro
    lea dx,sTcp
    call puts
    mov al,1
    call countVal
    call putNum
    lea dx,sUdp
    call puts
    mov al,2
    call countVal
    call putNum
    lea dx,sIcmp
    call puts
    mov al,3
    call countVal
    call putNum
; --- records per source, stored at the source's first record
    mov scanners,0
    mov si,0
stSrc:
    mov bx,si
    shl bx,1
    mov srcHits[bx],0
    call isFirst
    jc stSrcNext
    mov di,si
stCount:
    call sameSrc
    jne stCntNext
    inc srcHits[bx]
stCntNext:
    inc di
    cmp di,trCnt
    jb stCount
    call countPorts
    mov ax,scCnt
    cmp ax,threshold
    jb stSrcNext
    inc scanners
stSrcNext:
    inc si
    cmp si,trCnt
    jb stSrc
    lea dx,sScanners
    call puts
    mov ax,scanners
    call putNum
; --- three busiest sources
    lea dx,sTop
    call puts
    mov cx,3
stTop:
    call topSource
    loop stTop
    ret
statReport endp

; topSource: print the source with the most records in srcHits, then
; clear its count so that the next call finds the next one
topSource proc
    push ax
    push bx
    push cx
    push dx
    push si
    push di
    mov ax,0                     ; best count so far
    mov si,0                     ; its record index
    mov di,0
tsNext:
    mov bx,di
    shl bx,1
    cmp srcHits[bx],ax
    jbe tsSkip
    mov ax,srcHits[bx]
    mov si,di
tsSkip:
    inc di
    cmp di,trCnt
    jb tsNext
    cmp ax,0
    je tsOut                     ; no sources left
    mov bx,si
    shl bx,1
    mov srcHits[bx],0
    push si
    shl si,1
    shl si,1
    add si,offset trSrc
    mov dl,' '
    call putc
    call putc
    call putIP
    pop si
    push ax
    mov al,20
    call gotoCol
    pop ax
    call putNum
    lea dx,sHits
    call puts
; --- how many of them were blocked?
    mov cx,0
    mov di,si
tsBlk:
    call sameSrc
    jne tsBlkNext
    cmp trDec[di],2
    jne tsBlkNext
    inc cx
tsBlkNext:
    inc di
    cmp di,trCnt
    jb tsBlk
    mov ax,cx
    call putNum
    call newLine
tsOut:
    pop di
    pop si
    pop dx
    pop cx
    pop bx
    pop ax
    ret
topSource endp

end main

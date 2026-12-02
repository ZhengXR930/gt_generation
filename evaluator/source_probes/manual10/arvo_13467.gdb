set pagination off
set confirm off
set breakpoint pending on
set follow-exec-mode same
set follow-fork-mode parent
set detach-on-fork on
break cs_disasm
commands
 silent
 printf "SOURCE_NODE cs_disasm\\n"
 printf "handle=%p code=%p code_len=%lu address=%lu count=%lu\\n",$rdi,$rsi,$rdx,$rcx,$r8
 x/8bx $rsi
 bt 12
 disable 1
 continue
end
run /tmp/poc

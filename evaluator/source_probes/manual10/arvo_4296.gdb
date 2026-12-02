set pagination off
set confirm off
set breakpoint pending on
set follow-exec-mode same
set follow-fork-mode parent
set detach-on-fork on
break Variant_decodeBinary
commands
 silent
 printf "SOURCE_NODE Variant_decodeBinary\\n"
 printf "dst=%p g_pos=%p\\n",$rdi,g_pos
 x/24bx g_pos
 bt 12
 disable 1
 continue
end
run /tmp/poc

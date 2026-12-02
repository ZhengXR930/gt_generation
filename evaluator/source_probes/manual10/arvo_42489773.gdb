set pagination off
set confirm off
set follow-exec-mode same
set follow-fork-mode parent
set detach-on-fork on
break blosc2_frame_from_sframe
commands
 silent
 printf "SOURCE_NODE blosc2_frame_from_sframe\\n"
 printf "sframe=%p len=%ld copy=%d header_frame_len_bytes\\n",$rdi,$rsi,$edx
 x/32bx $rdi+16
 bt 12
 disable 1
 continue
end
run /tmp/poc

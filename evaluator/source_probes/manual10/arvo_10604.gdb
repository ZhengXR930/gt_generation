set pagination off
set confirm off
set breakpoint pending on
set follow-exec-mode same
set follow-fork-mode parent
set detach-on-fork on
break src/server/ua_server_binary.c:691
commands
 silent
 printf "SOURCE_NODE processCompleteChunkWithoutChannel_line691\\n"
 printf "server=%p connection=%p message=%p message_length=%lu message_data=%p\\n",$rdi,$rsi,$rdx,*(unsigned long*)$rdx,*(void**)($rdx+8)
 x/48bx *(void**)($rdx+8)
 bt 12
 disable 1
 continue
end
break processCompleteChunkWithoutChannel
commands
 silent
 printf "SOURCE_NODE processCompleteChunkWithoutChannel_entry\\n"
 bt 12
 disable 2
 continue
end
run /tmp/poc

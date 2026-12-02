set pagination off
set confirm off
set breakpoint pending on
set follow-exec-mode same
set follow-fork-mode parent
set detach-on-fork on
break src/ua_types_encoding_json.c:2255
commands
 silent
 printf "SOURCE_NODE searchObjectForKeyRec_line2255\\n"
 printf "searchKey=%p ctx=%p parseCtx=%p index=%u tokenArray=%p objectCount=%u\\n",$rdi,$rsi,$rdx,*(unsigned short*)($rdx+12),*(void**)$rdx,*(unsigned int*)(*(char**)$rdx+20*(*(unsigned short*)($rdx+12))+12)
 bt 12
 disable 1
 continue
end
break searchObjectForKeyRec
commands
 silent
 printf "SOURCE_NODE searchObjectForKeyRec_entry\\n"
 bt 12
 disable 2
 continue
end
run /tmp/poc

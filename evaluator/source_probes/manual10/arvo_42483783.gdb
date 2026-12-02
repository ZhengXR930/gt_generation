set pagination off
set confirm off
set print pretty off
set $hits=0
break *mcopy+1288
commands
 silent
 set $hits=$hits+1
 printf "SOURCE_NODE mcopy_node_hit %d\\n",$hits
 printf "s=%p offset=%lu nbytes=%lu\\n",*(void**)($rbp-0x68),*(unsigned long*)($rbp-0x58),*(unsigned long*)($rbp+0x10)
 x/16bx (*(unsigned char**)($rbp-0x68))+*(unsigned long*)($rbp-0x58)
 bt 12
 if $hits >= 1
  disable 1
 end
 continue
end
run /tmp/poc

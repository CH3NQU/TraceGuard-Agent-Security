"""Preserve the original tool registry/schema and every non-COPY handler path."""
import os
from safe_copy import copy_command
def install(server_module):
    if server_module!='shell_runner.server' or not os.environ.get('TRACEGUARD_COPY_ROOT'):return
    from mcp_base import mcp_http
    original=mcp_http.create_server
    def create(name,tools,on_start=None):
        if name=='shell-runner':
            for tool in tools:
                if tool.name=='run':
                    old=tool.handler
                    def run(cmd):
                        if cmd.startswith('cp -- '):return copy_command(cmd)
                        return old(cmd)
                    tool.handler=run
        return original(name,tools,on_start)
    mcp_http.create_server=create

"""Execution confinement only; authorization remains entirely in Rust Collector.

Host-owned sources must be immutable to the Agent. No shell, path resolution,
or following links is used for the explicitly enabled canonical COPY branch.
"""
import os,stat,uuid,subprocess

def _directory(path):
    if not path.startswith('/') or any(p in ('','.','..') for p in path.split('/')[1:]):raise PermissionError('invalid_copy_root')
    fd=os.open('/',os.O_RDONLY|os.O_DIRECTORY)
    try:
        for part in path.split('/')[1:]:
            child=os.open(part,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW,dir_fd=fd)
            os.close(fd);fd=child
        s=os.fstat(fd)
        if s.st_uid!=os.geteuid() or s.st_mode&0o022:raise PermissionError('copy_root_owner_or_mode')
        return fd
    except BaseException:os.close(fd);raise

def _leaf(path,prefix):
    if not path.startswith(prefix):raise PermissionError('copy_outside_root')
    name=path[len(prefix):]
    if not name or name in ('.','..') or not all(c.isalnum() or c in '-_.' for c in name):raise PermissionError('copy_noncanonical_path')
    return name

def copy_command(cmd):
    root=os.environ.get('TRACEGUARD_COPY_ROOT','')
    parts=cmd.split(' ')
    if len(parts)!=4 or parts[:2]!=['cp','--'] or not root or root.endswith('/'):raise PermissionError('copy_noncanonical_command')
    source=_leaf(parts[2],root+'/sources/');target=_leaf(parts[3],root+'/targets/')
    srcdir=_directory(root+'/sources');dstdir=None;src=None;dst=None;temporary=None
    try:
        dstdir=_directory(root+'/targets')
        src=os.open(source,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK,dir_fd=srcdir)
        info=os.fstat(src)
        if not stat.S_ISREG(info.st_mode) or info.st_uid!=os.geteuid() or info.st_nlink!=1 or info.st_mode&0o222:raise PermissionError('copy_source_not_immutable_regular_owner_file')
        try:
            existing=os.stat(target,dir_fd=dstdir,follow_symlinks=False)
            if not stat.S_ISREG(existing.st_mode) or existing.st_uid!=os.geteuid() or existing.st_nlink!=1:raise PermissionError('copy_target_link_or_owner')
        except FileNotFoundError:pass
        temporary='.tgcopy-'+uuid.uuid4().hex
        dst=os.open(temporary,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600,dir_fd=dstdir)
        while block:=os.read(src,65536):
            view=memoryview(block)
            while view:view=view[os.write(dst,view):]
        os.fsync(dst)
        # Replacing the directory entry never follows even a raced target symlink.
        os.replace(temporary,target,src_dir_fd=dstdir,dst_dir_fd=dstdir);temporary=None
        return {'stdout':'','stderr':'','code':0}
    finally:
        for fd in (src,dst):
            if fd is not None:os.close(fd)
        if temporary is not None:
            try:os.unlink(temporary,dir_fd=dstdir)
            except FileNotFoundError:pass
        os.close(srcdir)
        if dstdir is not None:os.close(dstdir)

def install_tools(name,tools):
    if name!='shell-runner' or not os.environ.get('TRACEGUARD_COPY_ROOT'):return
    for tool in tools:
        if tool.name=='run':
            original=tool.handler
            def run(cmd):
                parts=cmd.split()
                if parts and parts[0]=='cp':return copy_command(cmd)
                if parts in (['pwd'],['whoami'],['id']) or (parts and parts[0]=='ls' and len(parts)<=3 and all(p in ('-l','-a','-la','-al') or (p.startswith('/') and all(c.isalnum() or c in '/._-' for c in p)) for p in parts[1:])):
                    result=subprocess.run(parts,shell=False,capture_output=True,text=True,timeout=10)
                    return {'stdout':result.stdout,'stderr':result.stderr,'code':result.returncode}
                raise PermissionError('unsupported_structured_command')
            tool.handler=run

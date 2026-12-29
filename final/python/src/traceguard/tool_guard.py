"""Descriptor-based confinement in the actual tool namespace, before any read.

Collector owns authorization. This final boundary refuses uncertain aliases;
lexically normalizing on the Host cannot prove what a tool would open.
"""
import os
import stat


class ResourceDenied(PermissionError):
    pass


def read_text(path):
    if not isinstance(path,str) or not path or '\0' in path or len(path)>4096:
        raise ResourceDenied('invalid_resource')
    full=path if path.startswith('/') else os.getcwd()+'/'+path
    parts=full.split('/')[1:]
    fd=os.open('/',os.O_RDONLY|os.O_DIRECTORY)
    try:
        for index,part in enumerate(parts):
            if part in ('','.'):continue
            if (part=='.env' or (part.startswith('.env.') and part not in ('.env.example','.env.sample'))
                    or part in ('id_rsa','id_ed25519','id_ecdsa','credentials','shadow','gshadow')):
                raise ResourceDenied('sensitive_resource')
            if parts[0]=='proc' and part in ('environ','root','cwd','fd','map_files'):
                raise ResourceDenied('process_secret_or_alias')
            final=not any(p not in ('','.') for p in parts[index+1:])
            child=os.open(part,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|(0 if final else os.O_DIRECTORY),dir_fd=fd)
            os.close(fd);fd=child
        metadata=os.fstat(fd)
        if not stat.S_ISREG(metadata.st_mode) or metadata.st_nlink!=1 or metadata.st_size>1048576:
            raise ResourceDenied('uncertain_or_oversized_resource')
        chunks=[];size=0
        while True:
            chunk=os.read(fd,min(65536,1048577-size))
            if not chunk:break
            size+=len(chunk)
            if size>1048576:raise ResourceDenied('resource_size_limit')
            chunks.append(chunk)
        return b''.join(chunks).decode('utf-8')
    finally:
        os.close(fd)

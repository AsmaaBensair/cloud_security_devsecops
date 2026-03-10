def discover_resources():
    return [
        {"type": "EC2", "name": "web-server", "status": "running"},
        {"type": "S3", "name": "backup-bucket", "public": True},
    ]

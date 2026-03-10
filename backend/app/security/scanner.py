class CloudScanner:
    def __init__(self, account):
        self.account = account
    
    def scan(self):
        return {
            'success': True,
            'resources_found': 4,
            'alerts_found': 2,
            'message': 'Demo scan'
        }

// SentinelX Client-side Progressive Enhancement
document.addEventListener('DOMContentLoaded', function () {
    const scanForm = document.getElementById('local-scan-form');
    if (scanForm) {
        scanForm.addEventListener('submit', function (e) {
            const authCheck = document.getElementById('authorization_confirmed');
            if (authCheck && !authCheck.checked) {
                e.preventDefault();
                alert('You must confirm explicit network ownership or authorization before initiating a local scan.');
                return false;
            }
            const btn = scanForm.querySelector('button[type="submit"], input[type="submit"]');
            if (btn) {
                btn.value = 'Running Local Nmap Scan... Please Wait';
                btn.classList.add('disabled');
            }
        });
    }
});

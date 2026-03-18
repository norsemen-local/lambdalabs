#!/bin/bash
set -e

echo "[LambdaLabs] Starting SecureLife Insurance Portal..."
echo "[LambdaLabs] Initializing Tomcat with insurance theme..."

# Start Tomcat in background
catalina.sh start

# Wait for Tomcat to fully initialize and deploy the WAR
echo "[LambdaLabs] Waiting for application deployment..."
sleep 20

# Check if the application has been deployed
while [ ! -f "/usr/local/tomcat/webapps/ROOT/WEB-INF/jsp/index.jsp" ]; do
    echo "[LambdaLabs] Waiting for application to deploy..."
    sleep 5
done

echo "[LambdaLabs] Application deployed. Injecting insurance theme..."

# Copy theme files to the deployed webapp
cp /tmp/insurance_theme.css /usr/local/tomcat/webapps/ROOT/
cp /tmp/insurance_enhancements.js /usr/local/tomcat/webapps/ROOT/

# Set proper permissions
chmod 644 /usr/local/tomcat/webapps/ROOT/insurance_theme.css
chmod 644 /usr/local/tomcat/webapps/ROOT/insurance_enhancements.js

# Backup original JSP
cp /usr/local/tomcat/webapps/ROOT/WEB-INF/jsp/index.jsp /usr/local/tomcat/webapps/ROOT/WEB-INF/jsp/index.jsp.original

# Inject our CSS and JS into the JSP
sed -i 's|</head>|<link rel="stylesheet" href="/insurance_theme.css" type="text/css"/>\n</head>|g' /usr/local/tomcat/webapps/ROOT/WEB-INF/jsp/index.jsp
sed -i 's|</body>|<script src="/insurance_enhancements.js"></script>\n</body>|g' /usr/local/tomcat/webapps/ROOT/WEB-INF/jsp/index.jsp

# Verify theme injection was successful
if grep -q "insurance_theme.css" /usr/local/tomcat/webapps/ROOT/WEB-INF/jsp/index.jsp; then
    echo "[LambdaLabs] ✅ Insurance theme successfully injected!"
    echo "[LambdaLabs] 🛡️ SecureLife Insurance Portal is ready"
    echo "[LambdaLabs] 🎯 Educational security testing environment active"
    echo "[LambdaLabs] 🔒 Struts2 S2-067 vulnerability available for testing"
else
    echo "[LambdaLabs] ❌ Theme injection failed - running with original interface"
fi

# Show application status
echo "[LambdaLabs] Application accessible at: http://localhost:8080/"
echo "[LambdaLabs] Debug port available at: 5005"
echo "[LambdaLabs] Container ready for security testing"

# Keep container running by following logs
tail -f /usr/local/tomcat/logs/catalina.out

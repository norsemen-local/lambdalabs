# =============================================================================
# LambdaLabs — SecureLife Insurance Portal (Struts2 S2-067)
# =============================================================================
# Educational security testing environment with insurance portal theme.
# Built on Tomcat 9 + JDK 17 with a vulnerable Struts2 application.
#
# Multi-arch build (amd64 + arm64):
#   docker buildx build --platform linux/amd64,linux/arm64 \
#     -t mickeyatl/lambdalabs-struts2-insurance:latest --push .
# =============================================================================

FROM tomcat:9.0.99-jdk17-temurin-jammy

# Labels
LABEL maintainer="LambdaLabs Project <lambdalabs@security.edu>"
LABEL description="SecureLife Insurance Portal - Educational Security Testing Environment"
LABEL version="1.0.0"
LABEL vulnerability="Struts2 S2-067 File Upload"
LABEL education="true"

# Deploy the vulnerable Struts2 WAR as ROOT application
COPY struts2-s2-067.war /usr/local/tomcat/webapps/ROOT.war

# Copy insurance portal theme files (injected at runtime by init script)
COPY insurance_theme.css /tmp/
COPY insurance_enhancements.js /tmp/

# Copy and set up the init script
COPY lambdalabs-insurance-init.sh /usr/local/bin/lambdalabs-insurance-init.sh
RUN chmod +x /usr/local/bin/lambdalabs-insurance-init.sh

# Environment variables
ENV LAMBDALABS_VERSION=2.0
ENV LAMBDALABS_THEME=insurance-portal
ENV VULNERABILITY=struts2-s2-067
ENV EDUCATIONAL_USE=true

# Health check
HEALTHCHECK --interval=30s --timeout=10s --start-period=60s --retries=3 \
  CMD curl -f http://localhost:8080/ || exit 1

# Expose HTTP and Java debug ports
EXPOSE 8080 5005

# Enable Java remote debugging
ENV CATALINA_OPTS="-agentlib:jdwp=transport=dt_socket,address=*:5005,server=y,suspend=n"

# Use custom init script as entrypoint
ENTRYPOINT []
CMD ["/usr/local/bin/lambdalabs-insurance-init.sh"]

@echo off
echo(
set /p adminemail="Please enter your Google email address: "

:createproject
gyb project create -e "%adminemail%"
if not ERRORLEVEL 1 goto projectdone
echo(
echo Project creation failed.
:retryproject
set /p retryproj="Do you want to retry project creation? [y or n] "
if /I "%retryproj%"=="y" goto createproject
if /I "%retryproj%"=="n" (
  echo(
  echo Skipping project creation. You can run it later with:
  echo(
  echo   gyb project create -e "%adminemail%"
  goto userauth
)
echo Please answer y or n.
goto retryproject
:projectdone

:userauth
echo(
set /p authyn="Do you want to authorize GYB to access email for %adminemail%? [y or n] "
if /I "%authyn%"=="n" (
  echo(
  echo You can authorize a user later by running:
  echo(
  echo   gyb auth login -e "%adminemail%"
  goto saauth
)
if /I not "%authyn%"=="y" (
  echo(
  echo Please answer y or n.
  goto userauth
)
gyb auth login -e "%adminemail%"
if not ERRORLEVEL 1 goto saauth
echo(
echo User authorization failed. Say n to skip user authorization.
goto userauth

:saauth
echo(
set /p yn="Are you a Google Workspace admin backing up user mail via a service account? [y or n] "
if /I "%yn%"=="n" (
  echo(
  echo You can authorize a service account later by running:
  echo(
  echo   gyb auth check-service-account -e "%adminemail%" -s
  goto sadone
)
if /I not "%yn%"=="y" (
  echo(
  echo Please answer y or n.
  goto saauth
)
echo(
set /p regularuser="Please enter the email address of a regular Google Workspace user: "
echo Note: GYB 2.0 uses keyless Google Application Default Credentials (ADC) for service accounts.
echo Ensure ADC is configured (e.g. 'gcloud auth application-default login') before checking scopes.
echo Checking service account scopes. This will fail the first time. Follow the steps to authorize and retry. It can take a few minutes for scopes to PASS after they have been authorized in the admin console.
gyb auth check-service-account -e "%regularuser%" -s
if not ERRORLEVEL 1 goto sadone
echo(
echo Service account authorization failed. Confirm ADC is configured and you entered the scopes correctly in the admin console. It can take a few minutes for scopes to PASS after they are entered in the admin console so if you are sure you entered them correctly, go grab a coffee and then hit Y to try again. Say N to skip admin authorization.
goto saauth
:sadone

echo(
echo GYB installation and setup complete!
:alldone
pause

// server side secure communiation
#include<stdio.h>
#include<stdlib.h>
#include<string.h>
#include<unistd.h>
#include<arpa/inet.h>
#include<pthread.h>
#include<time.h>
#include<ctype.h>

#define PORT 8080
#define MAX_CLIENTS 20
#define BUFFER_SIZE 1024
#define AUTH_BUFFER 300

// Global Varibles
pthread_mutex_t fileLock=PTHREAD_MUTEX_INITIALIZER;

pthread_mutex_t reportLock=PTHREAD_MUTEX_INITIALIZER;

int totalEvents=0;
int totalAlerts=0;
int totalIncidents=0;

int infoCount=0;
int lowCount=0;
int mediumCount=0;
int highCount=0;
int criticalCount=0;

// Severity Priority Number
enum Severity
{
	INFO = 1,
	LOW = 2,
	MEDIUM = 3,
	HIGH = 4,
	CRITICAL = 5
};

typedef struct
{
	int socket;
	struct sockaddr_in address;
} ClientInfo;

// Helper Functions
// Time Stamp
void getTimeStamp(char *timeBuffer)
{
	time_t now=time(NULL);
	struct tm *t=localtime(&now);
	strftime(timeBuffer,50,"%Y-%m-%d %H:%M:%S",t);
}

// Convert to Uppercase to Msg
void toUpperCase(char str[])
{
	for(int i=0; str[i]!='\0'; i++)
		str[i]=toupper((unsigned char)str[i]);
}

// Give priority to message
int getPriority(char message[])
{
	if(strstr(message,"RANSOMWARE") ||
	        strstr(message,"ATTACK") ||
	        strstr(message,"BREACH"))
		return CRITICAL;   // 5

	if(strstr(message,"MALWARE") ||
	        strstr(message,"UNAUTHORIZED") ||
	        strstr(message,"INTRUSION"))
		return HIGH;       // 4

	if(strstr(message,"LOGIN FAILED") ||
	        strstr(message,"WARNING") ||
	        strstr(message,"ERROR"))
		return MEDIUM;     // 3

	if(strstr(message,"SCAN") ||
	        strstr(message,"LOGIN SUCCESS"))
		return LOW;        // 2

	if(strstr(message,"LOGIN"))
		return INFO; 	// 1

	return INFO;           // 1
}

// convert the number back to the same text
const char *getPriorityText(int priority)
{
	switch(priority)
	{
	case CRITICAL:
		return "CRITICAL";
	case HIGH:
		return "HIGH";
	case MEDIUM:
		return "MEDIUM";
	case LOW:
		return "LOW";
	default:
		return "INFO";
	}
}

// Priority Based Distribution
const char *assignTeam(int priority)
{
	if(priority==CRITICAL)
		return "SOC_TEAM";

	if(priority==HIGH)
		return "SECURITY_ADMIN_TEAM";

	if(priority==MEDIUM)
		return "SYSTEM_ADMIN_TEAM";

	return "MONITOR_TEAM";
}

// Incident Status
const char *incidentStatus(int priority)
{
	if(priority>=HIGH)
		return "OPEN";

	return "MONITORING";
}

// Suggest Action
const char *suggestAction(int priority)
{
	switch(priority)
	{
	case CRITICAL:
		return "Isolate affected host immediately and begin incident response.";

	case HIGH:
		return "Block malicious source and investigate affected systems.";

	case MEDIUM:
		return "Review authentication logs and verify user activity.";

	case LOW:
		return "Continue monitoring suspicious activity.";

	default:
		return "No immediate action required.";
	}
}

// Register Client
int registerClient(char username[], char password[])
{
	pthread_mutex_lock(&fileLock);

	FILE *fp = fopen("clients.txt", "a+");

	if(fp == NULL)
	{
		pthread_mutex_unlock(&fileLock);
		return 0;
	}

	char user[100];
	char pass[100];

	rewind(fp);

	while(fscanf(fp,"%s %s",user,pass)!=EOF)
	{
		if(strcmp(user,username)==0)
		{
			fclose(fp);
			pthread_mutex_unlock(&fileLock);
			return 0;
		}
	}

	fprintf(fp,"%s %s\n",username,password);

	fclose(fp);

	pthread_mutex_unlock(&fileLock);

	return 1;
}

// Authenticate Client
int authenticate(char username[],char password[])
{
	pthread_mutex_lock(&fileLock);

	FILE *fp=fopen("clients.txt","r");

	if(fp==NULL)
	{
		pthread_mutex_unlock(&fileLock);
		return 0;
	}

	char user[100];
	char pass[100];

	while(fscanf(fp,"%s %s",user,pass)!=EOF)
	{
		if(strcmp(user,username)==0 &&
		        strcmp(pass,password)==0)
		{
			fclose(fp);
			pthread_mutex_unlock(&fileLock);
			return 1;
		}
	}

	fclose(fp);

	pthread_mutex_unlock(&fileLock);

	return 0;
}

// Save incident_report
void generateReport()
{
	pthread_mutex_lock(&reportLock);

	FILE *fp=fopen("incident_report.txt","w");

	if(fp)
	{
		fprintf(fp,"=====================================\n");
		fprintf(fp," Security Incident Report\n");
		fprintf(fp,"=====================================\n\n");

		fprintf(fp,"Total Events      : %d\n",totalEvents);
		fprintf(fp,"INFO Events       : %d\n",infoCount);
		fprintf(fp,"LOW Events        : %d\n",lowCount);
		fprintf(fp,"MEDIUM Events     : %d\n",mediumCount);
		fprintf(fp,"HIGH Events       : %d\n",highCount);
		fprintf(fp,"CRITICAL Events   : %d\n",criticalCount);

		fprintf(fp,"\n");

		fprintf(fp,"Total Alerts      : %d\n",totalAlerts);
		fprintf(fp,"Total Incidents   : %d\n",totalIncidents);

		fclose(fp);
	}

	pthread_mutex_unlock(&reportLock);
}
// Save security_logs
void saveLog(char data[])
{
	pthread_mutex_lock(&fileLock);

	FILE *fp=fopen("security_logs.txt","a");

	if(fp)
	{
		fprintf(fp,"%s\n",data);
		fclose(fp);
	}

	pthread_mutex_unlock(&fileLock);
}

// Save alerts
void saveAlert(char data[])
{
	pthread_mutex_lock(&fileLock);

	FILE *fp=fopen("alerts.txt","a");

	if(fp)
	{
		fprintf(fp,"%s\n",data);
		fclose(fp);
	}

	pthread_mutex_unlock(&fileLock);
}

// Client Thread
void *clientHandler(void *arg)
{
	ClientInfo *client=(ClientInfo*)arg;

	int clientSocket=client->socket;

	char ip[INET_ADDRSTRLEN];

	inet_ntop(AF_INET,&client->address.sin_addr,ip,sizeof(ip));

	int port=ntohs(client->address.sin_port);

	char buffer[BUFFER_SIZE];

	while(1)
	{
		memset(buffer,0,sizeof(buffer));

		int bytes=recv(clientSocket,buffer,sizeof(buffer)-1,0);

		if(bytes<=0)
		{
			printf("[DISCONNECTED] %s:%d disconnected.\n", ip, port);

			break;
		}

		buffer[bytes]='\0';

		printf("[LOG] %s:%d\n", ip, port);
		printf("%s", buffer);

		char originalBuffer[BUFFER_SIZE];
		strncpy(originalBuffer, buffer, sizeof(originalBuffer) - 1);
		originalBuffer[sizeof(originalBuffer) - 1] = '\0';

		char upperBuffer[BUFFER_SIZE];
		strncpy(upperBuffer, buffer, sizeof(upperBuffer) - 1);
		upperBuffer[sizeof(upperBuffer) - 1] = '\0';
		toUpperCase(upperBuffer);

		char timestamp[50];
		getTimeStamp(timestamp);

		char hostname[100] = "UNKNOWN";
		sscanf(upperBuffer, "[%[^]]", hostname);

		char *msg = strchr(upperBuffer, ']');

		if(msg != NULL)
			msg++;

		char application[100] = "";
		char eventMessage[700] = "";

		sscanf(msg, "%s %[^\n]", application, eventMessage);

		int priority = getPriority(upperBuffer);

		pthread_mutex_lock(&reportLock);

		totalEvents++;

		switch(priority)
		{
		case INFO:
			infoCount++;
			break;

		case LOW:
			lowCount++;
			break;

		case MEDIUM:
			mediumCount++;
			break;

		case HIGH:
			highCount++;
			break;

		case CRITICAL:
			criticalCount++;
			break;
		}

		pthread_mutex_unlock(&reportLock);
		const char *priorityText = getPriorityText(priority);
		const char *assignedTeam=assignTeam(priority);

		const char *status=incidentStatus(priority);

		const char *action=suggestAction(priority);
		char output[2500];

		snprintf(output,
		         sizeof(output),

		         "[LOG] %s:%d\n"
		         "%s"
		         "<%s> [Level-%d]\n"
		         "Time       : %s\n"
		         "Host       : %s\n"
		         "Application: %s\n"
		         "Message    : %s\n"
		         "AssignedTo : %s\n"
		         "Status     : %s\n"
		         "Action     : %s\n\n",

		         ip,
		         port,
		         originalBuffer,
		         priorityText,
		         priority,
		         timestamp,
		         hostname,
		         application,
		         eventMessage,
		         assignedTeam,
		         status,
		         action);

		printf("\n");
		printf("Priority : %s\n",priorityText);
		printf("Time     : %s\n",timestamp);
		printf("Host     : %s\n",hostname);
		printf("App      : %s\n",application);
		printf("Message  : %s\n",eventMessage);
		printf("Assigned : %s\n",assignedTeam);
		printf("Status   : %s\n",status);
		printf("Action   : %s\n",action);
		printf("\n");

		saveLog(output);

		if(priority>=HIGH)
		{
			pthread_mutex_lock(&reportLock);

			totalAlerts++;
			totalIncidents++;

			pthread_mutex_unlock(&reportLock);

			printf("******** ALERT GENERATED ********\n");

			char alertOutput[3000];

			snprintf(alertOutput,
			         sizeof(alertOutput),

			         "%s"
			         "******** ALERT GENERATED ********\n"
			         "Assigned Team : %s\n"
			         "Status        : %s\n"
			         "Suggested Fix : %s\n\n",

			         output,
			         assignedTeam,
			         status,
			         action);

			saveAlert(alertOutput);

			generateReport();
		}
	}

	close(clientSocket);

	free(client);

	pthread_exit(NULL);
}

int main()
{
	int serverSocket;

	struct sockaddr_in serverAddr;

	socklen_t clientLen=sizeof(struct sockaddr_in);

	serverSocket=socket(AF_INET,SOCK_STREAM,0);

	serverAddr.sin_family=AF_INET;
	serverAddr.sin_addr.s_addr=INADDR_ANY;
	serverAddr.sin_port=htons(PORT);

	bind(serverSocket,
	     (struct sockaddr*)&serverAddr,
	     sizeof(serverAddr));

	listen(serverSocket,MAX_CLIENTS);

	printf("=====================================\n");
	printf("Security Alert Management Server\n");
	printf("Listening on Port %d\n",PORT);
	printf("=====================================\n");

	while(1)
	{
		ClientInfo *client=malloc(sizeof(ClientInfo));

		client->socket=accept(serverSocket,
		                      (struct sockaddr*)&client->address,
		                      &clientLen);

		char authBuffer[AUTH_BUFFER];

		memset(authBuffer,0,sizeof(authBuffer));

		int bytes=recv(client->socket,
		               authBuffer,
		               sizeof(authBuffer)-1,
		               0);

		if(bytes<=0)
		{
			close(client->socket);
			free(client);
			continue;
		}

		authBuffer[bytes]='\0';

		char command[20];
		char username[100];
		char password[100];

		sscanf(authBuffer,"%s %s %s",
		       command,
		       username,
		       password);

		if(strcmp(command,"REGISTER")==0)
		{
			if(registerClient(username,password))
			{
				send(client->socket,
				     "REGISTER_SUCCESS",
				     16,
				     0);
			}
			else
			{
				send(client->socket,
				     "USER_ALREADY_EXISTS",
				     19,
				     0);

				close(client->socket);
				free(client);
				continue;
			}
		}
		else if(strcmp(command,"LOGIN")==0)
		{
			if(authenticate(username,password))
			{
				send(client->socket,
				     "AUTH_SUCCESS",
				     12,
				     0);
			}
			else
			{
				send(client->socket,
				     "AUTH_FAILED",
				     11,
				     0);

				close(client->socket);
				free(client);
				continue;
			}
		}
		else
		{
			close(client->socket);
			free(client);
			continue;
		}

		char ip[INET_ADDRSTRLEN];

		inet_ntop(AF_INET,
		          &client->address.sin_addr,
		          ip,
		          sizeof(ip));

		int port=ntohs(client->address.sin_port);

		printf("\n[CONNECTED] %s:%d connected.\n", ip, port);

		pthread_t tid;

		pthread_create(&tid,NULL,clientHandler,client);

		pthread_detach(tid);
	}

	close(serverSocket);

	return 0;
}
